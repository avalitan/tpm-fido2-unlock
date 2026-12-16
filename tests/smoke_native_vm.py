#!/usr/bin/env python3
"""Compare Rust with Python on a disposable software TPM and CanoKey."""

import copy
import hmac
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from tpm2_pytss import ESAPI, ESYS_TR

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import identity
import management
import provider


def invoke(binary, root, policy, tcti, token_path, volumes=1):
    policy_file = root / 'policy.json'
    policy_file.write_text(json.dumps(policy))
    with tempfile.TemporaryDirectory(prefix='sockets-', dir=root) as temporary:
        paths = [str(Path(temporary) / f'{index}.sock') for index in range(volumes)]
        args = ['systemd-socket-activate']
        for path in paths:
            args += ['--listen', path]
        args += [binary, '/unused', '--identity-policy', str(policy_file),
                 '--socket-activated', '--device', token_path, '--client-timeout', '8',
                 '--test-tcti', tcti]
        for path in paths:
            args += ['--socket-path', path]
        with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                for _ in range(100):
                    if all(Path(path).is_socket() for path in paths):
                        break
                    if process.poll() is not None:
                        raise RuntimeError('socket activation process exited before listening')
                    time.sleep(.02)
                from contextlib import ExitStack
                with ExitStack() as stack:
                    connections = []
                    for path in paths:
                        connection = stack.enter_context(socket.socket(socket.AF_UNIX))
                        connection.settimeout(12)
                        connection.connect(path)
                        connections.append(connection)
                    keys = []
                    for connection in connections:
                        data = bytearray()
                        while chunk := connection.recv(64):
                            data.extend(chunk)
                        keys.append(bytes(data))
                _, log = process.communicate(timeout=12)
                if process.returncode:
                    if any(keys):
                        raise RuntimeError('failed process released key bytes')
                    return None, log.decode()
                return keys, log.decode()
            finally:
                if process.poll() is None:
                    process.kill()


def setup_entry(root, tpm, parent, index, authority, token, name):
    with identity.Token(token) as device:
        record = device.create(f'native-smoke.{name}')
        device.prove(record)
        unlock = device.create(f'native-smoke.unlock.{name}', hmac_secret=True)
        params = dict(version=2, presence=True, pin=False, uv=False,
                      rp=unlock['rp'], public_key=unlock['public_key'],
                      credential=unlock['credential'], salt=provider.encode(os.urandom(32)),
                      identity=identity.fingerprint(record))
        expected = device.unlock(params)
    bundle = management.seal(tpm, index, parent, params, authority, 'sha256:4,7,11', 'uki')
    management.approve(tpm, bundle, authority)
    path = root / f'{name}.json'
    path.write_text(json.dumps(bundle))
    return dict(name=name, identity=record, bundle=str(path)), bundle, params, expected


def main():
    if socket.gethostname() != 'nixos-trial' or os.geteuid() != 0:
        raise SystemExit('Only run as root in the disposable trial VM')
    if 'CanoKey' not in provider.run('fido2-token', '-L').decode():
        raise SystemExit('Expected the CanoKey emulator')
    os.umask(0o077)
    binary = sys.argv[1]
    token = provider.select_token()
    with tempfile.TemporaryDirectory(prefix='native-smoke-', dir='/var/tmp') as temporary:
        root = Path(temporary)
        state = root / 'state'
        state.mkdir()
        address = str(root / 'tpm')
        tcti = f'swtpm:path={address}'
        with subprocess.Popen(['swtpm', 'socket', '--tpm2', '--tpmstate', f'dir={state}',
                               '--server', f'type=unixio,path={address}',
                               '--ctrl', f'type=unixio,path={address}.ctrl',
                               '--flags', 'not-need-init,startup-clear'],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as simulator:
            try:
                for _ in range(100):
                    if Path(address).is_socket():
                        break
                    time.sleep(.02)
                authority = management.new_authority()
                owner = os.urandom(32)
                with ESAPI(tcti) as tpm:
                    index, parent = management.initialize(tpm, owner)
                    primary, first, params, key = setup_entry(root, tpm, parent, index, authority, token, 'primary')
                    backup, _, _, backup_key = setup_entry(root, tpm, parent, index, authority, token, 'backup')
                    following = management.seal(tpm, index, parent, params, authority, 'sha256:4,7,11', 'uki',
                                                epoch=first['epoch'] + 1)
                    management.approve(tpm, following, authority)
                first_policy = dict(version=1, keys=[primary, backup])
                second_policy = dict(version=1, keys=[backup, primary])
                received, log = invoke(binary, root, first_policy, tcti, token, volumes=2)
                if received is None:
                    raise RuntimeError(log)
                assert len(received) == 2 and all(hmac.compare_digest(item, key) for item in received)
                received, log = invoke(binary, root, second_policy, tcti, token)
                if received is None:
                    raise RuntimeError(log)
                assert hmac.compare_digest(received[0], backup_key)
                # Format only this disposable regular file with Python's key.
                image = root / 'disposable.img'
                with image.open('xb') as handle:
                    handle.truncate(32 * 1024 * 1024)
                provider.run('cryptsetup', 'luksFormat', '--batch-mode', '--type', 'luks2',
                             '--pbkdf', 'pbkdf2', '--pbkdf-force-iterations', '1000',
                             '--key-file', '-', str(image), data=backup_key)
                provider.run('cryptsetup', 'open', '--test-passphrase', '--key-file', '-',
                             str(image), data=received[0])
                print('PASS: Python-enrolled primary, backup and shared listeners agree byte for byte.', flush=True)

                def reject(bundle):
                    Path(primary['bundle']).write_text(json.dumps(bundle))
                    received, _ = invoke(binary, root, first_policy, tcti, token)
                    assert received is None

                corrupt = copy.deepcopy(first)
                corrupt['approvals'][0]['signature'] = provider.encode(bytes(256))
                reject(corrupt)
                corrupt = dict(first, envelope=provider.encode(bytes(32)))
                reject(corrupt)
                corrupt = dict(first, approvals=[])
                with ESAPI(tcti) as tpm:
                    management.approve(tpm, corrupt, authority, expected=os.urandom(32))
                reject(corrupt)
                mismatched = dict(version=1, keys=[dict(backup, bundle=primary['bundle'])])
                Path(primary['bundle']).write_text(json.dumps(first))
                received, _ = invoke(binary, root, mismatched, tcti, token)
                assert received is None
                print('PASS: bad signature, changed envelope, unapproved PCRs and wrong identity release no key.', flush=True)

                Path(primary['bundle']).write_text(json.dumps(management.epoch_set(first, following)))
                received, log = invoke(binary, root, first_policy, tcti, token)
                assert received is not None and hmac.compare_digest(received[0], key), log
                with ESAPI(tcti) as tpm:
                    index = tpm.tr_from_tpmpublic(first['index'])
                    tpm.tr_set_auth(ESYS_TR.OWNER, owner)
                    tpm.nv_increment(index, auth_handle=ESYS_TR.OWNER)
                received, log = invoke(binary, root, first_policy, tcti, token)
                assert received is not None and hmac.compare_digest(received[0], key), log
                reject(first)
                print('PASS: dynamic epoch routing and TPM rollback rejection.', flush=True)

                subprocess.run([binary, 'close-phase', '--pcr', '15', '--test-tcti', tcti],
                               check=True, timeout=12)
                reject(following)
                print('PASS: the Rust phase closer blocks further unsealing.', flush=True)
            finally:
                simulator.terminate()
                simulator.wait(timeout=5)


if __name__ == '__main__':
    main()
