"""Shared by the VM test scripts, so that their results never depend on which of them ran last."""

def pf_vm_cmd(D, nat="10.0.2.2"):
    """Shell command for the VM that writes run/pf.vm.conf: the shipped rules plus the two things only the VM needs. The
    laptop reaches the guest from QEMU's NAT address, and the outsider sends from the second network card (10.0.3.0/24);
    under default-deny both have to be named."""
    return (f"awk '/# ops laptop/ {{print; print \"pass in quick proto 6 from {nat} to any port {{ 22 8088 }}\"; "
            f"print \"pass in quick proto 17 from {{ {nat} 10.0.3.0/24 }} to any port 30509\"; next}} {{print}}' "
            f"{D}/etc/pf.conf > {D}/run/pf.vm.conf")
