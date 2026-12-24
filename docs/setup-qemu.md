# QEMU environment, from nothing to a running vehicle

Prerequisites and builds: [reproduce.md](reproduce.md). **Replayed from nothing on 2026-12-13** (fresh clone, fresh overlay, new SSH key, models copied, llama.cpp built from a new checkout): end-to-end 14 of 14, demo rehearsal 17 of 17, encryption 9 of 9. The image is QNX's own quickstart image; we add nothing to it on disk, we copy our software in after boot.

## 1. The machines

| Role | Where it runs | Address seen by the vehicle |
|---|---|---|
| Vehicle | QEMU guest (QNX 8.0 x86_64) | |
| Operator laptop, telemetry backend, ECU simulator | your host | `10.0.2.2` |
| Attacker (a second device) | your host, through a second virtual network card | `10.0.3.2` |

The second card exists so that an attacker can be banned without banning the laptop. No second computer is needed.

Forwarded to the host: ssh `2222`, dashboard `8088`, SOME/IP `udp 30509` (first card) and `udp 30510` (second card).

## 2. Check virtualisation

```bash
ls -l /dev/kvm                 # must exist and be readable by you (group kvm)
sudo usermod -aG kvm $USER     # if not; then log in again (WSL: wsl --shutdown)
qemu-system-x86_64 --version   # 10.x
```

Without KVM the VM still boots, but model scenarios are too slow to use.

## 3. Unpack the image

Install `com.qnx.qnx800.quickstart.qemu` in QNX Software Center. It delivers split archives and an unpack script in `~/qnx800/images/qemu/`. Unpack **on a Linux filesystem** (in WSL not on a Windows drive, which breaks the sparse disk):

```bash
mkdir -p ~/qnx-images/qemu && cd ~/qnx-images/qemu
cat ~/qnx800/images/qemu/*.tar.gz.* | tar -xzf -
stat -c %s qemu/output/disk-qemu          # 50826834432 for the 2026-09-02 image
```

If the disk fills your drive, unpack it sparsely:
`cat ~/qnx800/images/qemu/*.tar.gz.* | tar -xzOf - qemu/output/disk-qemu | dd of=qemu/output/disk-qemu bs=1M conv=sparse`

## 4. First boot and SSH key (once)

```bash
ssh-keygen -t ed25519 -N '' -f ~/.ssh/sq_vm_ed25519
cd ~/qnx_demo
SQ_VM_SERIAL=/tmp/sqser qnx-reuse/vm/run-qemu.sh ~/qnx-images/qemu/qemu/output --ref
```

`--ref` writes changes to an overlay in `~/.sq-vm/`; the unpacked image stays clean. In a second terminal open the serial console and log in as `root` / `root` (the prompt can take several minutes on the first boot):

```bash
socat -,raw,echo=0,escape=0x1d UNIX-CONNECT:/tmp/sqser      # or: nc -U /tmp/sqser
```

On the console, allow root by key, and only from the QEMU host (paste your own public key):

```sh
mkdir -p ~root/.ssh && chmod 700 ~root/.ssh
echo 'ssh-ed25519 AAAA... (contents of ~/.ssh/sq_vm_ed25519.pub)' >> ~root/.ssh/authorized_keys
chmod 600 ~root/.ssh/authorized_keys
printf 'PerSourcePenaltyExemptList 10.0.2.2/32\nMatch User root Address 10.0.2.2\n    PermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-sentinel-vm.conf
/usr/bin/sshd -t -f /etc/ssh/sshd_config && kill -HUP $(cat /var/run/sshd.pid)
sync; toybox sleep 30; sync
```

**Do not skip the last line.** Stopping QEMU is like pulling the power. Stopped right after writing, even after a `sync`, the key file was found empty on the next boot (seen twice on a fresh overlay, 2026-12-13); with the half-minute wait it survived.

The exempt line matters: the failed-login scenario would otherwise lock your own host out for a while.

Check from the host. `K` is used in the rest of this page:

```bash
K="-i $HOME/.ssh/sq_vm_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
ssh $K -p 2222 root@localhost 'uname -a'
```

## 5. Start it for real

```bash
SQ_VM_NIC2=1 SQ_VM_MONITOR=/tmp/sqmon SQ_VM_SERIAL=/tmp/sqser SQ_VM_RAM=8G \
    qnx-reuse/vm/run-qemu.sh ~/qnx-images/qemu/qemu/output --ref
```

| Variable | Meaning |
|---|---|
| `SQ_VM_NIC2=1` | the attacker's network card |
| `SQ_VM_MONITOR` | QEMU monitor: used to "pull the cable" (`set_link net0 off`) |
| `SQ_VM_SERIAL` | console that still works with the cable out |
| `SQ_VM_RAM` | `8G` for the pipeline, `4G` is enough without models; do not give more than the host can spare |

## 5a. Bring the VM to the verified level (same as the Pi)

The tests of record ran on the 2026/10/30 kernel with the packages listed in `qnx-reuse/vm/packages.lock`. The 2026-09-02 image as downloaded has an older kernel and packages. From the repository root:

```bash
source ~/qnx800/qnxsdp-env.sh
qnx-reuse/vm/make-kernel.sh ~/qnx-images/qemu/qemu/output ~/qnx-images/qemu-current   # new boot image; the download is not changed
qnx-reuse/vm/run-qemu.sh ~/qnx-images/qemu-current/output --ref                       # start this one from now on
qnx-reuse/vm/upgrade.sh -i ~/.ssh/sq_vm_ed25519                                       # packages; needs the VM to reach repo.oss.qnx.com
qnx-reuse/vm/check-state.sh -i ~/.ssh/sq_vm_ed25519                                   # compare with the record
```

The first boot of the new image directory makes a new, empty overlay: do section 4 (SSH key) once on it. `upgrade.sh` installs what the repository offers on the day, so `check-state.sh` lists any package that has moved since the record.

The VM's package versions are not all the Pi's: on 2026-12-13 QNX's x86_64 repository offered older builds of some packages (gnutls, file, gdb among them) than the aarch64 one, and five packages are held back by the image's own constraints.

Not yet run as one sequence on a freshly unpacked image: each step has run, on an overlay that already had the SSH key.

Note: with the second network card, the newer kernel numbers the interfaces the other way round (`vtnet0` is the second card). Nothing in the project depends on the names.

## 6. Models (only for the model scenarios)

```bash
original/workflows/get-models.sh vm
ssh $K -p 2222 root@localhost 'mkdir -p /data/models'
scp $K -P 2222 ~/models/{gemma-4-E2B_q4_0-it.gguf,bge-small-en-v1.5-q8_0.gguf,Qwen3-4B-Instruct-2507-Q4_K_M.gguf} root@localhost:/data/models/
```

## 7. Deploy and start

Deploy **after every boot** of the VM: the image has no `/mydata`, and the link that deploy creates does not survive a reboot.

```bash
source ~/qnx800/qnxsdp-env.sh
original/workflows/deploy.sh x86_64 root@localhost -p 2222 $K
```

The VM sees all your traffic as `10.0.2.2`, which the shipped rules do not allow. The test script writes a rules file and a firewall file that do, starts the stack and runs the checks:

```bash
python3 original/workflows/e2e_vm.py --nic2 127.0.0.1:30510 -p 2222 $K
```

To start it by hand afterwards:

```bash
S=/mydata/sentinel
ssh $K -p 2222 root@localhost "SQ_LAPTOP=10.0.2.2 SQ_UPLINK=10.0.2.2:7443 SQ_RULES=$S/run/sentinel-rules.vm.json \
    SQ_PF_CONF=$S/run/pf.vm.conf SQ_LLM_MODEL=/data/models/gemma-4-E2B_q4_0-it.gguf SQ_LLM_MEM=8192 $S/scripts/start-vehicle.sh start"
ssh $K -p 2222 root@localhost $S/scripts/start-vehicle.sh rebaseline
```

Leave out `SQ_LLM_MODEL` and add `SQ_NO_LLM=1` to run without a model. With a model, the start takes some minutes: the file is hashed first. Dashboard: <http://localhost:8088>.

## 8. Stop and reset

| To | Do |
|---|---|
| stop the vehicle | `start-vehicle.sh stop` |
| stop the VM | first flush the guest's disk and give it half a minute (`ssh $K -p 2222 root@localhost 'sync; toybox sleep 30; sync'`), then `echo quit \| nc -U -q 2 /tmp/sqmon` |
| start over from a clean image | delete the overlay `~/.sq-vm/*.qcow2` (repeat section 4) |

## 9. Problems seen

| Symptom | Cause and fix |
|---|---|
| `ROOT LOGIN REFUSED` | section 4, the `sshd_config.d` file |
| the SSH key is refused after a restart | the VM was stopped before the disk was flushed: repeat section 4 |
| ssh suddenly refused for a few minutes | the per-source penalty: add the exempt line |
| `/mydata/...: not found` after a reboot | deploy again |
| guest very slow, or the host freezes | the VM has more RAM than the host can spare, or KVM is off |
| one end-to-end check fails on a freshly booted VM, then passes | the first memory-heavy step can bunch frames together; run it once more |
| model "hash mismatch" or "not in the pinned manifest" | download again with `get-models.sh` |

## 10. Optional: bridge networking, and two models

**Bridge.** The default is user-mode networking with port forwards (no sudo). To give the guest its own 192.168.122.x address instead (libvirt's `virbr0`), allow the bridge once and start with `SQ_VM_NET=bridge`:

```bash
sudo mkdir -p /etc/qemu && echo 'allow virbr0' | sudo tee /etc/qemu/bridge.conf
sudo chmod u+s /usr/lib/qemu/qemu-bridge-helper     # QEMU attaches to virbr0 without running as root
```

**Two models.** The pipeline with both default models needs an 11 GB VM (`SQ_VM_RAM=11G`): `python3 original/workflows/pipeline_vm.py --real --duo`. With three models configured, the watcher plus one deeper model and the checks that use them together (E13a to E13d, E13s, E13q) passed on 2026-12-14. The two-model switch has not run on QEMU: the development laptop cannot keep an 11 GB VM up through a model run. Speeds from a VM are not comparable with the Pi.

