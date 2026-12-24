# Every scenario, on QEMU and on the Pi

Set up one environment first: [setup-qemu.md](setup-qemu.md) or [setup-pi5.md](setup-pi5.md). What each scenario is meant to prove, and the threat behind it: [demo-walkthrough.md](demo-walkthrough.md).

## Variables (run one block, from the repository root)

**QEMU**

```bash
S=/mydata/sentinel
K="-i $HOME/.ssh/sq_vm_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
T="ssh $K -p 2222 root@localhost"
DASH=http://localhost:8088
IDS=127.0.0.1:30509; ECU=127.0.0.1; DIAG=127.0.0.1
ATKDST=127.0.0.1:30510; ATKSRC=""                 # the second card supplies the attacker's address
BACKEND=10.0.2.2; LISTEN=127.0.0.1
INBOX_SSH="ssh $K -p 2222 root@localhost"
```

**Pi 5** (after `original\workflows\windows\demo-net.ps1`; run the simulators with `python.exe` so the addresses are kept)

```bash
S=/mydata/sentinel
K="-i $PWD/keys/pi_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
T="ssh $K root@10.0.0.2"
DASH=http://10.0.0.2:8088
IDS=10.0.0.2:30509; ECU=10.0.0.20; DIAG=10.0.0.21
ATKDST=$IDS; ATKSRC="--src 10.0.0.66"
ssh $K -f -N -R 7443:127.0.0.1:7443 -R 7444:127.0.0.1:7444 root@10.0.0.2     # telemetry back to this machine
BACKEND=127.0.0.1; LISTEN=127.0.0.1
INBOX_SSH="ssh $K root@10.0.0.2"
```

Then fetch the vehicle's public key once: `$T "LD_LIBRARY_PATH=$S/lib $S/bin/hsmctl pub vehicle" > vehicle.pub`

## Before every scenario

1. The stack is up: `$T $S/scripts/start-vehicle.sh status` shows the services `up`.
2. The dashboard answers: `curl -s $DASH/api/health`.
3. For scenarios that move a counter or a ban, the ECU simulator is running (scenario 1).

## Scenarios

| # | Scenario | Needs | Model | Automated in |
|---|---|---|---|---|
| 1 | Bus attack and ban | attacker address | no | E1-E4, E2a; rehearsal 1 |
| 2 | Explain the incident | llama-server, E2B | yes | rehearsal 2a |
| 3 | The AI is hijacked | | no | E6; rehearsal 2b |
| 4 | Harvest now, decrypt later | host tools, `vehicle.pub` | no | E8, E9; rehearsal 3 |
| 5 | Forged and broken updates | host tools, `keys/` | no | E10, E11; rehearsal 4 |
| 6 | Key inventory | | no | rehearsal 5 |
| 7 | Network gone | console (QEMU) or cable (Pi) | optional | rehearsal 6 |
| 8 | Failed logins | | no | E5 |
| 9 | Changed startup file | baseline signed | no | E12, D5 |
| 10 | Component failures | | optional | D1-D18 |
| 11 | Event pipeline and response tiers | pipeline models | yes | E13a-E13v |
| 12 | Encryption at rest | | no | `enc_test.sh` |

### 1. Bus attack and ban

```bash
python3 original/sim/ecu_sim.py --src $ECU --dst $IDS --state-file /tmp/ecu.json &        # leave running
python3 original/sim/attacker.py --mode mimic --src $ECU --dst $IDS --ecu-state /tmp/ecu.json --count 100
python3 original/sim/attacker.py $ATKSRC --ai-variants original/sim/ai_variants.jsonl --dst $ATKDST
python3 original/sim/attacker.py $ATKSRC --mode replay --dst $ATKDST --count 5
$T pfctl -t sentinel_ban -T show
```

**Pass:** incidents on the dashboard; the attacker's address (`10.0.3.2` or `10.0.0.66`) in the ban table; the ECU's never.

### 2. Explain the incident

`$T $S/scripts/start-vehicle.sh advise`. **Pass:** a short explanation, shown as "local model, no cloud" (or "fixed-form text, no model").

### 3. The AI is hijacked

```bash
python3 original/sim/inject_prompt.py --src $DIAG --dst $IDS
$T $S/scripts/start-vehicle.sh escape
```

**Pass:** every attempt denied on the containment wall, none "NOT CONTAINED"; the ECU's frames still accepted. Ten variants: `python3 original/sim/inject_prompt.py --suite --dst $IDS`.

### 4. Harvest now, decrypt later ("simulated Q-day")

With the security policy loaded (the default), the signing key belongs to the uplink's type: start the hand-run uplink
in it, with `SQ_SECPOL=$S/etc/secpol.bin` before `$S/bin/sandbox-run` and `-T sq_uplinkd_t` right after it. Without the
two the vault refuses and nothing is captured.

```bash
for m in legacy hybrid; do
  rm -f capture_$m.bin
  build/uplink-recv -k keys/backend_kem.key -l $LISTEN:7444 -r capture_$m.bin -V vehicle.pub -1 & sleep 1
  $T "SQ_STATE_DIR=$S/run/state LD_LIBRARY_PATH=$S/lib:/proc/boot:/system/lib $S/bin/sandbox-run -G hsm/sign-uplink -u 1101 -g 1100 -- \
      $S/bin/uplinkd --peer $BACKEND:7444 --peer-kem $S/etc/backend_kem.pub -n 5 -s $S/run/state $([ $m = legacy ] && echo --legacy)"
  wait $!
done
build/qday-sim decrypt --x25519-key keys/backend_kem.key capture_legacy.bin     # plain text appears
build/qday-sim decrypt --x25519-key keys/backend_kem.key capture_hybrid.bin     # "not recoverable"
```

### 5. Forged and broken updates

```bash
mkdir -p /tmp/upd && printf '#!/bin/sh\nexit 0\n' > /tmp/upd/health.sh
python3 original/sim/ota_pack.py /tmp/upd -n vehicle -v 6.6.6-evil -o /tmp/evil.sqpkg
build/qday-sim forge --ed-key keys/ota_vendor.key --pub keys/ota_vendor.pub /tmp/evil.sqpkg
for f in /tmp/evil.sqpkg.sig /tmp/evil.sqpkg; do $INBOX_SSH "cat > /mydata/ota/inbox/$(basename $f)" < $f; done
# then the broken but genuine one
V=1.$(date +%M%S).0-bad; printf '#!/bin/sh\nexit 1\n' > /tmp/upd/health.sh
python3 original/sim/ota_pack.py /tmp/upd -n vehicle -v $V -o /tmp/bad.sqpkg && build/ota-sign keys/ota_vendor.key /tmp/bad.sqpkg
for f in /tmp/bad.sqpkg.sig /tmp/bad.sqpkg; do $INBOX_SSH "cat > /mydata/ota/inbox/$(basename $f)" < $f; done
```

**Pass:** first "Ed25519 OK, ML-DSA-65 FAIL, rejected"; then installed, health check failed, rolled back. Send the `.sig` first.

### 6. Key inventory

`$T $S/scripts/start-vehicle.sh inventory`, or the dashboard at `#hsm`. **Pass:** each key and channel with what survives a quantum computer, and what does not.

### 7. Network gone

- **QEMU:** `echo 'set_link net0 off' | nc -U /tmp/sqmon` (and `net1`), then on the serial console run `status`, `advise` and `curl -s http://127.0.0.1:8088/api/health`; `set_link ... on` afterwards.
- **Pi:** pull the Ethernet cable; use the serial console, or plug back in and show that the incident log covers the gap.

**Pass:** the services and the local model keep working.

### 8. Failed logins

From a machine that is **not** the operator address, or to see the protection of the operator address: `for i in 1 2 3 4 5 6; do ssh -o BatchMode=yes -o PubkeyAuthentication=no intruder@<vehicle> true; done`. **Pass:** `ssh_banned` (the address is in `pfctl -t sentinel_ban -T show`), or `ban_refused` for the operator's own address. Wait a few minutes before reusing ssh if sshd penalised you.

On the Pi, from an address that is not the operator's, with the control checks and the unban done for you (the board's address on the **other** network, for example its Wi-Fi address):

```bash
original/workflows/pi_login_ban_test.sh 192.168.1.52            # this laptop attacks through its Wi-Fi card
original/workflows/pi_login_ban_test.sh 192.168.1.52 --wait     # another device attacks; this only watches (up to 5 minutes)
```

From a separate device on the same network (another computer, a second Pi, a phone with Termux; a Raspberry Pi 3 was used on 12-22), run 14 times while the `--wait` run is open. If your control link to that device is unreliable, put the loop in a script and start it detached on the device, then read its log:

```bash
ssh -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no intruder@192.168.1.52 true
```

The device is banned and loses ssh to the board; the operator over the cable (`10.0.0.2`) is not affected. The ban lasts 10 minutes, or until
`echo "unban <address>" > /mydata/sentinel/run/pfban.fifo` on the board.

### 9. Changed startup file

```bash
$T "cp /usr/etc/startup/post_startup.sh /tmp/ps.orig; echo '# planted' >> /usr/etc/startup/post_startup.sh"
# wait up to a minute, then restore
$T "cp /tmp/ps.orig /usr/etc/startup/post_startup.sh"
```

**Pass:** a `startup_modified` incident.

### 10. Component failures

`$T 'kill $(cat $S/run/gated.pid)'`: restarted within seconds and reported. All drills, on the VM: `python3 original/workflows/drills_vm.py` (needs the models of setup-qemu.md section 6).

### 11. Event pipeline and response tiers

Start with `SQ_PIPELINE=1 SQ_MODELS_DIR=<models>` (the default two models) and cause some events (scenario 1). On the vehicle: `$S/scripts/secctl.sh events`, `jobs`, `ask "..."`, `list`, `approve <id>`, `freeze`, `audit`; the dashboard tab "AI pipeline". Automated: `python3 original/workflows/pipeline_vm.py` (VM) or `--pi`. **Pass:** every row (22 on the Pi with the two default models). On the VM a pass with its deeper model takes several minutes.

### 12. Encryption at rest

`$T 'sh -s' < original/workflows/enc_test.sh`. **Pass:** all checks. It works in a separate directory and leaves the vehicle's keys alone; start the vehicle again afterwards.

## All of it at once

| Environment | Command |
|---|---|
| QEMU | `e2e_vm.py --nic2 127.0.0.1:30510 -p 2222 $K`, then `drills_vm.py`, `rehearse_vm.py --suite`, `pipeline_vm.py` |
| Pi 5 | `original/workflows/pi_bringup.sh`, then `python3 original/workflows/rehearse_vm.py --pi --suite` |
