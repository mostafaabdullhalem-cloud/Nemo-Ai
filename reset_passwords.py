r"""Set new passwords for the built-in accounts (admin and user). Run this on the server PC.

  .venv\Scripts\python tools\reset_passwords.py          both accounts
  .venv\Scripts\python tools\reset_passwords.py user     only 'user'

If NEMO_ADMIN_PASSWORD / NEMO_USER_PASSWORD are set in .env and pass the policy, those are used;
otherwise a random password is generated. The results are printed and appended to data/ACCOUNTS.txt.
Every session of a changed account ends immediately."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from nemo import auth, config, db  # noqa: E402

ENV_FOR = {'admin': 'NEMO_ADMIN_PASSWORD', 'user': 'NEMO_USER_PASSWORD'}


def main(argv):
    config.load_env_file()
    db.init_db()
    names = argv or ['admin', 'user']
    done = {}
    for n in names:
        env_name = ENV_FOR.get(n)
        wanted = (os.getenv(env_name) or None) if env_name else None
        try:
            done[n] = auth.reset_password(n, wanted)
        except LookupError as e:
            print(f'[skipped] {e}')
        except ValueError as e:
            print(f'[{n}] {env_name} was rejected ({e}); a random password was used instead.')
            done[n] = auth.reset_password(n)
    if not done:
        print('Nothing was reset.')
        return 1
    f = config.data_dir() / 'ACCOUNTS.txt'
    with open(f, 'a', encoding='utf-8') as fh:
        fh.write(auth.accounts_text(done, 'password reset'))
    try:
        os.chmod(f, 0o600)
    except OSError:
        pass
    for n, pw in done.items():
        print(f'{n}: {pw}')
    print(f'Also appended to {f}. Delete that file once you have noted the passwords.')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
