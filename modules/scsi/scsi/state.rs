//! Host and device states and their legal changes (Linux
//! `scsi_host_set_state`, `scsi_device_set_state`)

/// SCSI host states (mirrors Linux `enum scsi_host_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScsiHostState {
    Created = 1,
    Running = 2,
    Cancel = 3,
    Del = 4,
    Recovery = 5,
    CancelRecovery = 6,
    DelRecovery = 7,
}

impl ScsiHostState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Cancel => "cancel",
            Self::Del => "deleted",
            Self::Recovery => "recovery",
            Self::CancelRecovery => "cancel/recovery",
            Self::DelRecovery => "deleted/recovery",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "running" => Some(Self::Running),
            "cancel" => Some(Self::Cancel),
            "deleted" => Some(Self::Del),
            "recovery" => Some(Self::Recovery),
            "cancel/recovery" => Some(Self::CancelRecovery),
            "deleted/recovery" => Some(Self::DelRecovery),
            _ => None,
        }
    }
}

pub fn host_state_legal(from: ScsiHostState, to: ScsiHostState) -> bool {
    use ScsiHostState::*;
    from == to
        || match to {
            Created => false,
            Running => matches!(from, Created | Recovery),
            Recovery => matches!(from, Running),
            Cancel => matches!(from, Created | Running | CancelRecovery),
            CancelRecovery => matches!(from, Cancel | Recovery),
            Del => matches!(from, Created | Cancel | DelRecovery),
            DelRecovery => matches!(from, CancelRecovery),
        }
}

/// SCSI device states (mirrors Linux `enum scsi_device_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScsiDeviceState {
    Created = 0,
    Running = 1,
    Cancel = 2,
    Del = 3,
    Quiesce = 4,
    Offline = 5,
    TransportOffline = 6,
    Block = 7,
}

/// What a command is for, which decides in what states it is sent
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdClass {
    /// I/O, and all that users send
    Normal,
    /// Puts the device in a safe state as it goes away or rests (Linux
    /// BLK_MQ_REQ_PM): goes also to a device under removal
    Pm,
}

impl ScsiDeviceState {
    /// A command of `class` may be sent (Linux scsi_device_state_check)
    pub fn accepts(self, class: CmdClass) -> bool {
        match self {
            Self::Created | Self::Running => true,
            Self::Cancel | Self::Quiesce => class == CmdClass::Pm,
            Self::Offline | Self::TransportOffline | Self::Del | Self::Block => false,
        }
    }

    /// Neither gone nor given up (Linux scsi_device_online)
    pub fn online(self) -> bool {
        !matches!(self, Self::Offline | Self::TransportOffline | Self::Del)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Cancel => "cancel",
            Self::Del => "deleted",
            Self::Quiesce => "quiesce",
            Self::Offline => "offline",
            Self::TransportOffline => "transport-offline",
            Self::Block => "blocked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "running" => Some(Self::Running),
            "cancel" => Some(Self::Cancel),
            "deleted" => Some(Self::Del),
            "quiesce" => Some(Self::Quiesce),
            "offline" => Some(Self::Offline),
            "transport-offline" => Some(Self::TransportOffline),
            "blocked" => Some(Self::Block),
            _ => None,
        }
    }
}

pub fn device_state_legal(from: ScsiDeviceState, to: ScsiDeviceState) -> bool {
    use ScsiDeviceState::*;
    from == to
        || match to {
            Running => matches!(from, Created | Offline | TransportOffline | Quiesce | Block),
            Offline | TransportOffline => matches!(from, Created | Running | Quiesce | Block),
            Cancel => matches!(
                from,
                Created | Running | Quiesce | Offline | TransportOffline
            ),
            Del => matches!(from, Created | Cancel | Offline | TransportOffline | Block),
            Quiesce => matches!(from, Running | Offline | TransportOffline),
            Block => matches!(from, Running | Created),
            Created => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scsi_host_and_device_state_transitions() {
        use ScsiDeviceState as D;
        use ScsiHostState as H;
        assert!(host_state_legal(H::Created, H::Running));
        assert!(host_state_legal(H::Running, H::Recovery));
        assert!(host_state_legal(H::Recovery, H::Running));
        assert!(host_state_legal(H::Running, H::Cancel));
        assert!(host_state_legal(H::Cancel, H::Del));
        assert!(!host_state_legal(H::Running, H::Del));
        assert!(!host_state_legal(H::Del, H::Running));

        assert!(device_state_legal(D::Running, D::Cancel));
        assert!(device_state_legal(D::Cancel, D::Del));
        assert!(!device_state_legal(D::Del, D::Running));
        assert!(!device_state_legal(D::Cancel, D::Running));
        assert!(!device_state_legal(D::Running, D::Del));
        assert!(device_state_legal(D::Offline, D::Running));
    }

    /// A removal (Cancel) stops I/O and lets the last cache flush by
    #[test]
    fn what_a_state_lets_by() {
        use CmdClass::{Normal, Pm};
        use ScsiDeviceState::*;
        for (st, normal, pm) in [
            (Created, true, true),
            (Running, true, true),
            (Cancel, false, true),
            (Quiesce, false, true),
            (Del, false, false),
            (Offline, false, false),
            (TransportOffline, false, false),
            (Block, false, false),
        ] {
            assert_eq!((st.accepts(Normal), st.accepts(Pm)), (normal, pm), "{st:?}");
        }
    }
}
