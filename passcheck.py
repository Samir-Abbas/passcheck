"""Offline password composition analyser."""
import argparse
import getpass
import warnings

VERSION = '0.1.0'


def analyse_password(password: str) -> dict:
    return {
        'length': len(password),
        'uppercase': any(c.isupper() for c in password),
        'lowercase': any(c.islower() for c in password),
        'digits': any(c.isdecimal() for c in password),
        'symbols': any(not c.isalnum() and not c.isspace() for c in password),
        'whitespace': any(c.isspace() for c in password),
    }


def main():
    parser = argparse.ArgumentParser(description='Offline password composition analyser')
    parser.add_argument('--version', action='version', version=VERSION)
    parser.parse_args()
    print(f'PASSCHECK v{VERSION}')
    print('Offline password analysis — input is hidden.')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            password = getpass.getpass('Enter a sample password: ')
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        print('\nSecure input unavailable or cancelled.')
        return 1
    if not password:
        print('No password entered.')
        return 1
    result = analyse_password(password)
    del password
    print('\nPASSWORD COMPOSITION')
    for key, value in result.items():
        print(f'{key.capitalize():<15} {("Yes" if value else "No") if isinstance(value, bool) else value}')
    print('\nComposition alone does not establish password strength.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
