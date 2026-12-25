use thiserror::Error;
use wpmmcc_protocol::ErrorCode;

#[derive(Debug, Error, Clone)]
pub enum WorkflowEngineError {
    #[error("workflow DAG contains a cycle or invalid topology: {0}")]
    TopologyCycleDetected(String),

    #[error("workflow validation failed: {0}")]
    ValidationFailed(String),

    #[error("WORKFLOW_NODE_HOST_INCOMPATIBLE: {0}")]
    HostIncompatible(String),

    #[error("workflow execution failed ({code:?}): {message}")]
    NodeExecutionFailed { code: ErrorCode, message: String },

    #[error("workflow run cancelled: {0}")]
    Cancelled(String),
}

impl WorkflowEngineError {
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::TopologyCycleDetected(_) => ErrorCode::TopologyCycleDetected,
            Self::ValidationFailed(_) => ErrorCode::ValidationFailed,
            Self::HostIncompatible(_) => ErrorCode::EnvUnavailable,
            Self::NodeExecutionFailed { code, .. } => *code,
            Self::Cancelled(_) => ErrorCode::InternalError,
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::NodeExecutionFailed {
                code: ErrorCode::InternalError | ErrorCode::EnvUnavailable,
                ..
            }
        )
    }

    /// Map a non-success HTTP status code to a retryable vs non-retryable engine error.
    /// Permanent 4xx errors (except `429 Too Many Requests`) map to non-retryable
    /// `ValidationFailed`; `429` and `5xx` remain retryable `InternalError`.
    pub fn from_http_status(status: u16, message: String) -> Self {
        if (400..500).contains(&status) && status != 429 {
            Self::ValidationFailed(message)
        } else {
            Self::NodeExecutionFailed {
                code: ErrorCode::InternalError,
                message,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_classification_fails_fast_on_permanent_4xx_and_retries_429_and_5xx() {
        for permanent in [400_u16, 401, 403, 404, 409, 422] {
            let err = WorkflowEngineError::from_http_status(permanent, format!("HTTP {permanent}"));
            assert!(
                !err.is_retryable(),
                "HTTP {permanent} must NOT be retryable"
            );
            assert_eq!(err.error_code(), ErrorCode::ValidationFailed);
        }

        for transient in [429_u16, 500, 502, 503, 504] {
            let err = WorkflowEngineError::from_http_status(transient, format!("HTTP {transient}"));
            assert!(
                err.is_retryable(),
                "HTTP {transient} must remain retryable"
            );
            assert_eq!(err.error_code(), ErrorCode::InternalError);
        }
    }
}
