//! Test-only in-memory approval channel shared by bridge integration tests.

use std::collections::VecDeque;

use os_wire_proto::{ApprovalDecision, ApprovalRequest, ApprovalTransport, ProtoError};

#[derive(Debug, Default)]
pub struct InMemoryApprovalChannel {
    connected: bool,
    requests: Vec<ApprovalRequest>,
    decisions: VecDeque<ApprovalDecision>,
}

impl InMemoryApprovalChannel {
    #[must_use]
    pub fn new(connected: bool) -> Self {
        Self {
            connected,
            requests: Vec::new(),
            decisions: VecDeque::new(),
        }
    }
}

impl ApprovalTransport for InMemoryApprovalChannel {
    fn is_connected(&self) -> bool {
        self.connected
    }

    fn send_request(&mut self, request: &ApprovalRequest) -> Result<(), ProtoError> {
        request.validate()?;
        if !self.connected {
            return Err(ProtoError::NotInitialized);
        }
        self.requests.push(request.clone());
        Ok(())
    }

    fn poll_decision(&mut self) -> Result<Option<ApprovalDecision>, ProtoError> {
        Ok(self.decisions.pop_front())
    }

    fn send_decision(&mut self, decision: &ApprovalDecision) -> Result<(), ProtoError> {
        decision.validate()?;
        Ok(())
    }
}
