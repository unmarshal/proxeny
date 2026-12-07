use super::*;

pub(in crate::v2::service) fn disabled() -> ServiceError {
    Rejection::new(501, "OHTTP gateway not enabled").into()
}

impl V2Node {
    pub fn rotate_gateway_config(&self, _: &GatewayConfigPayload) -> Result<LogSeq> {
        Err(disabled())
    }
}
