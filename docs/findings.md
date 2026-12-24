# What building this on QNX 8.0 taught us

Each of these was seen on the Raspberry Pi 5 or the QEMU virtual machine. They are the points that cost time.

## Security policy and users

- **An ability survives the switch to an unprivileged user only if it is in the same `secpol.policy` statement as `nonroot`.** With
  abilities in separate statements, `pfctl` answered "/dev/pf: Operation not permitted" and starting a model server failed, although
  both commands worked untyped as that user.
- A type without any rule is dropped by the kernel. `secpolpush` works once per boot.
- In `secpol` the "any path below" wildcard is `...`, not `**`. A default-type rule of `/...` lets any root program serve `/dev/hsm`.
- Custom abilities must be declared in the policy and granted to the type; asking `sandbox-run` for one is not enough.
- Starting a program as another user with spawn removed needs `spawn_setuid`, `spawn_setgid` and `xprocess_able`. Signalling another
  user's process needs `signal:<numbers>`.
- `setgroups` is refused without `setgid:0`, so the services share one primary group instead of using supplementary groups.
- After `secpolpush`, `pidin` shows security types as numbers, in the order of the policy file.

## Services without root

- **The system log shows a program only the buffers of its own user.** A small root reader (`slog2info -w`) feeds the firewall daemon
  through a pipe.
- **A pipe's owner and mode are those the pipe manager saw when its first end was opened.** Set them before opening, or the owner gets
  "permission denied" although `ls` shows it as the owner.
- Root's home folder carries an ACL with an empty group entry: `chmod g+x` changes only the mask. Use `setfacl -m group::--x`.
- `..` in a path given to `realpath` can be resolved by name before a symbolic link is followed; give fixed folders explicitly.

## Storage, boot and drivers

- **A QNX6 encryption domain set on a volume's root encrypts nothing and reports success.** Set it on a directory, and test by
  locking and reading before putting data on it.
- The Pi 5 image boots only with `kernel_address=0x80000`.
- `wpa_supplicant` rejects a `country=` line on this driver, and needs the userland's `libcrypto` ahead of the boot image's copy.
- A router that shares one network name between 2.4 and 5 GHz can leave the board on a lossy 2.4 GHz link; `wifi.sh` can prefer 5 GHz
  and fall back ([troubleshooting.md](troubleshooting.md)).

## Models and CPU

- Two model servers on the same cores at the same priority each fell to about 0.3 tokens per second. Run one a priority below the other.
- A runmask for several cores is refused (`EINVAL`) unless the boot image defines that CPU cluster. Single cores are always allowed.
- A model that is writing an answer reads "idle" on its status endpoints; its CPU time does not.
- llama.cpp's Vulkan backend refused the whole V3D graphics chip because one unused quantisation type does not fit its 16 KB of shared
  memory; with a patch it runs, about 100 times slower than the CPU ([gpu.md](gpu.md)).
