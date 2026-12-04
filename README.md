# pwned-check

Has this password shown up in a data breach? Find out **without sending the password anywhere**.

```
$ pwned-check
type passwords to check (hidden). empty line to quit. only 5 hash characters ever leave this machine.
password:
  seen 9,659,365× in breaches: attackers try this one early, change it now
password:
  not found in any known breach
```

## how it stays private

1. Your password is hashed locally with SHA-1.
2. Only the **first 5 characters** of that hash go to the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) range API.
3. The API returns every breached hash suffix that starts with those 5 characters (hundreds of them, plus padding so even the response size gives nothing away).
4. The match happens on your machine.

The password is read with a hidden prompt, so it never ends up in your shell history.

## auditing

Got a list of SHA-1 password hashes (for example from your own app's user table)? Check them in bulk; lookups are cached per prefix:

```bash
pwned-check --hashes sha1-list.txt
```

Exit code is `1` if anything was found, so it drops straight into CI or scripts.

```bash
pip install git+https://github.com/alonized/pwned-check
```

Standard library only.

MIT
