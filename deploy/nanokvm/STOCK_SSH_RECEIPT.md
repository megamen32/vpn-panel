# Stock NanoKVM SSH state is not a successful SSH login

Source-only offline candidate for the existing firstboot and gift acceptance.
No device access, SSH activation, password handling, or live authentication
is performed by this checker. Use only a redacted receipt supplied by the
authorized operator; an internally consistent receipt is not independent
verification of the device.

## Pinned Sipeed 1.4.3 contract

The reviewed source is NanoKVM v1.4.3
[3b2ba7c0c1214f44da9d328f90bbdd025fac0413](https://github.com/sipeed/NanoKVM/tree/3b2ba7c0c1214f44da9d328f90bbdd025fac0413).

- server/router/vm.go protects GET /api/vm/ssh and POST /api/vm/ssh/enable
  under stock CheckToken. Stock auth must remain enabled, and normal
  authenticated vendor sessions must be handled only through the existing
  authorized operator, not this offline checker.
- server/service/vm/ssh.go implements GetSSHState by os.Stat of
  /etc/kvm/ssh_stop: explicitly missing means true; any other result
  (including an error that is not not-exist) means false. The GET's
  data.enabled is a *vendor flag observation*, not a listening socket,
  a successful SSH handshake, or an authentication proof.
- EnableSSH calls the fixed /etc/init.d/S50sshd permanent_on command
  and reports OkRsp only when that command exits successfully. The stock
  handler takes no user-supplied parameters. The exact stock script and
  resulting daemon configuration must be checked separately; no script
  invocation is proposed or implemented here.
- server/proto/response.go returns HTTP 200 even for application errors.
  A success envelope is code 0/msg "success"; for POST the data is null;
  for GET it is an object containing boolean enabled. HTTP 200 alone
  cannot establish anything about success or daemon readiness. After a
  successful POST, a fresh GET and actual authenticated SSH proof are
  separately required. The web settings switch flips its local state on
  successful response; that visual toggle is not a later status readback.

## Redacted acceptance record

The checker accepts strict JSON on stdin (maximum 64 KiB), no raw output,
host address, cookie, password, private key, or public key content.
It returns only fixed result categories, never echoes inputs.

Required fields: schema bezvpn.nanokvm.stock_ssh_receipt.v1, pinned
vendor_commit, evidence_kind (operator_observed or synthetic_fixture),
expected_host_key (canonical OpenSSH SHA256 fingerprint obtained by the
authorized operator independently), before_boot_id (canonical Linux boot
UUID), before (GET envelope), enable (POST envelope, or null if already
enabled), after and reboot (phase observations or null). Each phase uses
boot_id, status (fresh GET envelope), policy_exit, authorized, no_key,
wrong_key. If only flag state is observed, all four evidence fields must
be null, not speculative values.

For a complete phase the existing firstboot-enroll.sh verify-stock-ssh
must return exit 0 on the same boot. It checks a protected exact global
OpenSSH effective config; by itself this is **not** evidence of the
running daemon. The authorized operation must independently use the
expected host fingerprint and the approved key and successfully execute
a fixed read-only command observing that phase's actual boot UUID.
Record only the host fingerprint, publickey auth method, command boot
UUID and exit status. For no-key and independent wrong-key attempts,
record actual same-host SSH protocol authentication denial (not a timeout,
connection refusal, hostname/key mismatch or arbitrary exit code), offered
methods exactly publickey and no partial authentication. This demonstrates
password/keyboard-interactive are not offered on the tested path without
ever transmitting a password. It must not be inferred from policy text or
a successful positive key alone.

Post-reboot must have a different boot UUID, same expected device host
key, fresh flag and complete current proof. Do not mix receipts from
different devices, post-reboot proof from an older boot, or vendor
enable acknowledgments from an unrelated device. Keep actual receipt
collection and provenance in the existing authorized operator workflow,
not in the public repository. The checker cannot attest truthful
collection or that the operator actually observed these events.

Exit codes:
- 0: operator_receipt_consistent. All fields required by this contract
  are internally consistent, no independent device verification.
- 2: valid incomplete/fixture evidence, such as stock_flag_disabled,
  enable_ack_without_readback (flag unknown), stock_flag_enabled_unverified,
  post_reboot_proof_missing, fixture_only. Never a deploy/ready signal.
- 1: invalid_receipt, including malformed response or wrong identity.

Run network-free tests:
    python3 -B deploy/nanokvm/test_stock_ssh_receipt.py -v

Validate a previously authorized redacted record:
    python3 -B deploy/nanokvm/stock_ssh_receipt.py < receipt.json

This does not change stock authentication, invoke the vendor endpoint,
enable a listener, or alter the production firstboot enrollment gate.
Use the exact original firstboot guard and actual authorized acceptance;
do not replace either with this consistency checker.
