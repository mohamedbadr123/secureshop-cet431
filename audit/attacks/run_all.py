"""Run every attack script in this folder, one process each, and summarise.

By default every script attacks the instance you are already running on
http://127.0.0.1:5000 with its own database (instance/secureshop.db), so start
the project first:

    python run.py

and leave it running in its own window, then:

    python audit/attacks/run_all.py

Flags are passed on to every script:

    --port 5001                 the instance listens on another port
    --base-url http://host:5000 a different address
    --db-path path/to.db        a different database
    --isolated                  ignore the running instance and give each script
                                a throwaway copy of the project instead
    --keep-data                 leave the test accounts the scripts create

Every script asks what to attack before it runs, and this runner does the same:
as it walks through the twenty it shows each script's questions and waits for
your answer, with the value it would use in brackets, so pressing Enter keeps
the run as it is today. Add --no-ask to skip every question and run the whole
sweep unattended on the defaults.
"""

import argparse
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import DEFAULT_PORT, reachable  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Run every attack script in turn')
    parser.add_argument('--port', type=int, help='port the instance listens on')
    parser.add_argument('--base-url', help='address of the instance')
    parser.add_argument('--db-path', help="the instance's database")
    parser.add_argument('--isolated', action='store_true',
                        help='give each script a throwaway copy instead')
    parser.add_argument('--keep-data', action='store_true',
                        help='leave the test accounts the scripts create')
    parser.add_argument('--no-ask', action='store_true',
                        help='do not ask what to attack; every script uses its defaults')
    args = parser.parse_args()

    passthrough = ['--yes'] if args.no_ask else []
    for name in ('port', 'base_url', 'db_path'):
        value = getattr(args, name)
        if value is not None:
            passthrough += ['--' + name.replace('_', '-'), str(value)]
    for name in ('isolated', 'keep_data'):
        if getattr(args, name):
            passthrough.append('--' + name.replace('_', '-'))

    if not args.isolated:
        target = args.base_url or 'http://127.0.0.1:%d' % (args.port or DEFAULT_PORT)
        if not reachable(target.rstrip('/')):
            raise SystemExit(
                'Nothing answers at %s.\n\n'
                'Start the project first, in its own window, and leave it running:\n'
                '    python run.py\n\n'
                'or run this with --isolated to attack a throwaway copy instead.'
                % target)
        print('attacking the instance on %s\n' % target.rstrip('/'))
    if args.no_ask:
        print('--no-ask: the scripts will not ask, every one uses its defaults\n')

    scripts = sorted(path for path in glob.glob(os.path.join(HERE, '*.py'))
                     if os.path.basename(path) not in ('run_all.py', 'common.py'))
    # The brute-force script spends the sign-in budget on purpose, so it runs
    # last: everything before it then gets a clean limiter to work with.
    scripts.sort(key=lambda path: os.path.basename(path) == 'lab3_brute_force.py')
    print('%d attack scripts\n' % len(scripts))
    findings = []
    throttled = []
    errors = []
    for script in scripts:
        name = os.path.basename(script)
        print('=' * 70)
        print(name)
        print('=' * 70)
        env = dict(os.environ)
        if args.no_ask:
            env['SECURESHOP_ATTACK_NOASK'] = '1'
        result = subprocess.run([sys.executable, script] + passthrough,
                                cwd=os.path.dirname(HERE), env=env)
        if result.returncode == 2:
            throttled.append(name)
        elif result.returncode != 0:
            errors.append(name)
        print()

    print('=' * 70)
    print('%d scripts run, %d with a finding, %d stopped by the rate limiter'
          % (len(scripts), len(findings), len(throttled)))
    for name in findings:
        print('  FINDING: %s' % name)
    for name in errors:
        print('  ERROR (the script stopped on its own): %s' % name)
    for name in throttled:
        print('  RATE LIMITED (restart the app and run it again): %s' % name)
    if throttled:
        print('\nThe limiter counted about ten sign-ins and ten registrations from this\n'
              'address, which is the defence this project ships. Restart the app\n'
              '(Ctrl-C, then python run.py) and run the listed scripts again.')
    return 1 if findings or errors else 0


if __name__ == '__main__':
    sys.exit(main())
