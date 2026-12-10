import jsQR from 'jsqr';

const MAX_SCAN_EDGE_PX = 720;
const SCAN_INTERVAL_MS = 160;

export function cameraScanSupported(nav = globalThis.navigator) {
  return Boolean(nav?.mediaDevices?.getUserMedia);
}

function stopMediaStream(mediaStream) {
  if (!mediaStream) return;
  for (const track of mediaStream.getTracks()) {
    track.stop();
  }
}

function loadImageElement(file) {
  return new Promise((resolve, reject) => {
    const objectUrl = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(objectUrl);
      resolve({ source: img, width: img.naturalWidth, height: img.naturalHeight, release() {} });
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error('Could not load selected image.'));
    };
    img.src = objectUrl;
  });
}

async function decodeImageFile(file) {
  if (typeof globalThis.createImageBitmap === 'function') {
    const bitmap = await globalThis.createImageBitmap(file);
    return {
      source: bitmap,
      width: bitmap.width,
      height: bitmap.height,
      release() { bitmap.close(); },
    };
  }
  return loadImageElement(file);
}

function describeCameraError(error) {
  switch (error?.name) {
    case 'NotAllowedError':
    case 'PermissionDeniedError':
      return 'Camera access was denied. Allow camera access, scan from a photo below, or paste the payload.';
    case 'NotFoundError':
    case 'DevicesNotFoundError':
      return 'No camera found on this device. Scan from a photo below or paste the payload.';
    case 'NotReadableError':
    case 'TrackStartError':
      return 'Camera is in use by another app. Close it and retry, or scan from a photo below.';
    default:
      return 'Could not start camera. Scan from a photo below or paste the payload.';
  }
}

/**
 * Binds v1's modal camera + photo QR scanner (`jsqr`) onto `#qr-scanner-dialog`.
 */
export function createQrScanner({ dialog, video, statusEl, closeBtn, photoBtn, fileInput, onScanned }) {
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  let stream = null;
  let frameId = 0;
  let lastScanAt = 0;
  let sessionGen = 0;

  function setStatus(text) {
    if (statusEl) statusEl.textContent = text;
  }

  function releaseMedia() {
    sessionGen += 1;
    if (frameId) {
      cancelAnimationFrame(frameId);
      frameId = 0;
    }
    stopMediaStream(stream);
    stream = null;
    if (video) video.srcObject = null;
    if (fileInput) fileInput.value = '';
  }

  function close() {
    releaseMedia();
    if (dialog?.open) dialog.close();
  }

  function scanSource(source, width, height) {
    if (!context || !width || !height) return null;
    const scale = Math.min(1, MAX_SCAN_EDGE_PX / Math.max(width, height));
    const w = Math.max(1, Math.round(width * scale));
    const h = Math.max(1, Math.round(height * scale));
    canvas.width = w;
    canvas.height = h;
    context.drawImage(source, 0, 0, w, h);
    const imgData = context.getImageData(0, 0, w, h);
    const decoded = jsQR(imgData.data, w, h, { inversionAttempts: 'dontInvert' });
    return decoded?.data ?? null;
  }

  function loop(gen) {
    if (gen !== sessionGen || !dialog?.open) return;
    const now = performance.now();
    if (video && video.readyState >= 2 && now - lastScanAt >= SCAN_INTERVAL_MS) {
      lastScanAt = now;
      const text = scanSource(video, video.videoWidth, video.videoHeight);
      if (text) {
        close();
        onScanned?.(text);
        return;
      }
    }
    frameId = requestAnimationFrame(() => loop(gen));
  }

  async function open() {
    if (!dialog) return;
    if (typeof dialog.showModal === 'function' && !dialog.open) dialog.showModal();
    releaseMedia();
    const gen = sessionGen;
    if (!cameraScanSupported()) {
      setStatus('Live camera is unavailable here. Use "Scan from photo" below or paste the payload.');
      return;
    }
    setStatus('Starting camera…');
    try {
      const media = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' } },
        audio: false,
      });
      if (gen !== sessionGen || !dialog.open) {
        stopMediaStream(media);
        return;
      }
      stream = media;
      if (video) {
        video.srcObject = media;
        await video.play();
      }
      setStatus('Point the camera at the member’s QR code.');
      frameId = requestAnimationFrame(() => loop(gen));
    } catch (err) {
      setStatus(describeCameraError(err));
    }
  }

  closeBtn?.addEventListener('click', close);
  dialog?.addEventListener('close', releaseMedia);
  dialog?.addEventListener('click', ev => {
    if (ev.target === dialog) close();
  });
  photoBtn?.addEventListener('click', () => fileInput?.click());
  fileInput?.addEventListener('change', () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    void (async () => {
      try {
        setStatus('Scanning photo…');
        const img = await decodeImageFile(file);
        try {
          const text = scanSource(img.source, img.width, img.height);
          if (!text) {
            setStatus('No QR code found in that image. Try a clearer photo or paste the payload.');
            return;
          }
          close();
          onScanned?.(text);
        } finally {
          img.release();
        }
      } catch (err) {
        setStatus(err?.message || 'Could not read image.');
      }
    })();
  });

  return { open, close };
}
