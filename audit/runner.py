"""Run every attack against one build, each on a fresh database and server.

Usage: python3 runner.py BUILD_DIR BUILD_NAME PORT [ATTACK_ID ...]
Writes /workspace/build/evidence/<build>-<attack>.json
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import traceback
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack as A  # noqa: E402

BUILD_DIR = os.path.abspath(sys.argv[1])
BUILD_NAME = sys.argv[2]
PORT = int(sys.argv[3])
WANTED = sys.argv[4:] or list(A.ATTACKS)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'evidence')
PY = sys.executable
os.makedirs(OUT, exist_ok=True)


def wait_for(port, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def run(attack_id, port):
    fn = A.ATTACKS[attack_id]
    rundir = os.path.join('/tmp', 'secureshop-audit', '%s-%s' % (BUILD_NAME, attack_id))
    if os.path.exists(rundir):
        shutil.rmtree(rundir)
    os.makedirs(rundir)
    db_path = os.path.join(rundir, 'secureshop.db')
    env = dict(os.environ)
    env['DATABASE_URL'] = 'sqlite:///' + db_path
    env['PORT'] = str(port)
    env['HOST'] = '127.0.0.1'
    env.pop('FLASK_DEBUG', None)
    log = open(os.path.join(rundir, 'server.log'), 'w')
    server = subprocess.Popen([PY, 'run.py'], cwd=BUILD_DIR, env=env,
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        if not wait_for(port):
            raise RuntimeError('server did not start; see ' + os.path.join(rundir, 'server.log'))
        # wait until the store front answers
        for _ in range(80):
            try:
                with urllib.request.urlopen('http://127.0.0.1:%d/' % port, timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        ctx = A.Ctx('http://127.0.0.1:%d' % port, db_path, BUILD_NAME)
        started = time.time()
        result = fn(ctx)
        result['build'] = BUILD_NAME
        result['duration_s'] = round(time.time() - started, 1)
        result['db_path'] = db_path
    except Exception:
        result = {'id': attack_id, 'build': BUILD_NAME, 'error': traceback.format_exc()}
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()
    path = os.path.join(OUT, '%s-%s.json' % (BUILD_NAME, attack_id))
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump(result, fh, indent=1)
    print('%-6s %-6s %-10s %s' % (BUILD_NAME, attack_id, result.get('verdict', 'ERROR'),
                                  ' / '.join(result.get('notes', []))[:150]))
    if 'error' in result:
        print(result['error'])


if __name__ == '__main__':
    for i, attack_id in enumerate(WANTED):
        run(attack_id, PORT + i)
