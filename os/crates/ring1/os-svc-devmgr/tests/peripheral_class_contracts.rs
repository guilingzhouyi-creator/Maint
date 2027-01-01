//! Contract tests verifying `DriverClusterRegistry` classifies console keyboards as
//! `always-on` and GUI pointer hardware as `ring2-gui-only`.

use os_abi::constants::{
    BUS_KIND_PCIE_ECAM, INPUT_TRANSPORT_FLAG_VIRTIO_KBD, INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS,
    VIRTIO_SPEC_DEV_GPU, VIRTIO_SPEC_DEV_INPUT, VIRTIO_SPEC_PCI_VENDOR_ID,
};
use os_abi::device_abi::{DeviceDesc, PeripheralActivationPolicy, PeripheralClass};
use os_abi::runtime_telemetry::KernelRuntimeTelemetrySnapshot;
use os_svc_devmgr::DriverClusterRegistry;

#[test]
fn cluster_registry_distinguishes_console_kbd_and_gui_pointer_policies() {
    let mut kbd = DeviceDesc::empty();
    kbd.device_uid = 0x1001;
    kbd.bus_kind = BUS_KIND_PCIE_ECAM;
    kbd.vendor_id = VIRTIO_SPEC_PCI_VENDOR_ID;
    kbd.device_id = VIRTIO_SPEC_DEV_INPUT;
    kbd.class_code = 0x09;
    kbd.subclass = 0x00;

    let mut tablet = kbd;
    tablet.device_uid = 0x1002;

    let mut gpu = DeviceDesc::empty();
    gpu.device_uid = 0x2001;
    gpu.bus_kind = BUS_KIND_PCIE_ECAM;
    gpu.vendor_id = VIRTIO_SPEC_PCI_VENDOR_ID;
    gpu.device_id = VIRTIO_SPEC_DEV_GPU;
    gpu.class_code = 0x03;

    let mut rt = KernelRuntimeTelemetrySnapshot::ZERO;
    rt.input_transport_flags =
        INPUT_TRANSPORT_FLAG_VIRTIO_KBD | INPUT_TRANSPORT_FLAG_VIRTIO_TABLET_ABS;

    let mut reg: DriverClusterRegistry<8> = DriverClusterRegistry::ZERO;
    reg.sync_from_inventory(&[kbd, tablet, gpu], 1, &rt, 0);

    let e_kbd = reg.lookup(0x1001);
    assert!(e_kbd.is_some());
    if let Some(e) = e_kbd {
        assert_eq!(e.peripheral_class, PeripheralClass::ConsoleTextInput);
        assert_eq!(
            e.activation_policy,
            PeripheralActivationPolicy::AlwaysActive
        );
    }

    let e_ptr = reg.lookup(0x1002);
    assert!(e_ptr.is_some());
    if let Some(e) = e_ptr {
        assert_eq!(e.peripheral_class, PeripheralClass::GuiPointer);
        assert_eq!(
            e.activation_policy,
            PeripheralActivationPolicy::Ring2GuiOnly
        );
    }

    let e_gpu = reg.lookup(0x2001);
    assert!(e_gpu.is_some());
    if let Some(e) = e_gpu {
        assert_eq!(e.peripheral_class, PeripheralClass::DisplayScanout);
        assert_eq!(
            e.activation_policy,
            PeripheralActivationPolicy::AlwaysActive
        );
    }
}
