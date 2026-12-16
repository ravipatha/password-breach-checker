# Password Breach Checker

A small command line tool that checks password strength locally and can
check whether a password appears in a known breach corpus, without ever
sending the password itself over the network.

This is a portfolio and lab project built for learning and demonstration.
It is not a production security product, and it does not replace a
reputable password manager or multi-factor authentication.

Written in Python 3 using only the standard library. There is nothing to
install.

## Safety first

Never paste a real password into a website to "check" it. A website that
asks for your actual password could store it, log it, or be fake. Even a
well meaning site trains a dangerous habit.

This tool is designed so you do not have to trust it with much either:

- The password is typed at a hidden prompt using `getpass`. It is not
  echoed to the terminal.
- There is deliberately no command line argument for the password,
  because command line arguments can end up in shell history and process
  listings.
- The password is never printed, logged, or saved by this program.
- The optional breach check sends only the first 5 characters of a
  locally computed SHA-1 hash. See the k-anonymity explanation below.
- With `--offline`, nothing is sent anywhere at all.

Still, the safest habit is to generate a unique password for every
account with a reputable password manager, rather than checking passwords
you already use.

## What it checks

Local strength assessment, with no network access:

- Length in characters.
- Character variety across lowercase letters, uppercase letters, digits,
  symbols, and spaces.
- Whether the password matches a small bundled list of very common
  passwords, compared case-insensitively.
- A simple entropy estimate in bits.
- A score from 0 to 4 with a plain English label, plus practical tips.

Optional breach check:

- Looks the password up in the Have I Been Pwned password corpus using
  its range API and k-anonymity, and reports how many times it was found.

## How k-anonymity protects the password

In plain English:

1. Your computer turns the password into a SHA-1 hash locally. A hash is
   a one-way fingerprint: the same password always produces the same
   fingerprint, but the fingerprint cannot be turned back into the
   password.
2. Only the first 5 characters of that fingerprint are sent to the
   breach service. Many thousands of different passwords share the same
   first 5 characters, so the service cannot tell which one is yours.
   This is the k-anonymity idea: your request hides in a crowd.
3. The service replies with a list of fingerprint endings that start
   with those 5 characters, each with a count of how often that password
   appeared in breaches.
4. Your computer checks the list locally to see whether the rest of your
   fingerprint is in it. The service never learns the full fingerprint,
   and it never sees the password at all.

The request also asks the service to pad its response, so the size of
the reply does not leak extra information about the prefix.

## Usage

Check strength and the breach corpus:

```bash
python3 password_breach_checker.py
```

Check strength only, with no network access:

```bash
python3 password_breach_checker.py --offline
```

Either way, you will be prompted to type the password with input hidden.
Press Enter when done. Nothing you type is shown on screen.

## Sample output

The sample below uses the well-known synthetic test password
`password123`, typed at the hidden prompt, with `--offline`. It is a
sample only. No real password is shown, and the tool never echoes what
was typed.

```text
$ python3 password_breach_checker.py --offline
Enter the password to check (input is hidden):

Local strength assessment
-------------------------
Length: 11 characters
Character variety: 2 of 5 classes
Common password list match: yes
Estimated entropy: about 56.9 bits (estimate only)
Score: 0/4 (Very weak)

Tips:
- This is a very common password. Attackers try common passwords first, so choose something else.
- Use at least 12 characters. Longer is generally better, and a passphrase of several unrelated words is easier to remember than a short complex password.
- Use a unique password for every account, ideally generated and stored by a reputable password manager.
- Turn on multi-factor authentication where it is available.

Breach check skipped (offline mode).
```

Without `--offline`, the tool then reports either how many times the
password was found in the breach corpus, or that it was not found there.
A "not found" result is a good sign, not a guarantee.

## Running the tests

The tests run fully offline. The network fetch function is replaced with
a fake, and one test asserts that only a 5 character prefix is ever
passed to it.

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- The entropy figure is an estimate. It uses the simple formula of
  length multiplied by log2 of the character pool size, which assumes
  every character was chosen at random. Predictable patterns, dictionary
  words, names, and dates make a real password much weaker than the
  estimate suggests.
- The bundled common-password list is small. It catches only the most
  obvious choices. A password that is not on the list can still be weak
  or widely used.
- The breach corpus is not exhaustive. It contains passwords seen in
  known breaches that the service has collected. A password missing from
  the corpus may still have been exposed somewhere else, or may be easy
  to guess.
- The score is a rough guide for learning, not a measurement of real
  world safety. Uniqueness per account, a password manager, and
  multi-factor authentication matter more than chasing a score.
- SHA-1 is used only because the breach range API is keyed by SHA-1 hash
  prefixes. It is not used here to store passwords, and it should not be
  used for password storage in real systems.
- The breach check needs an internet connection and depends on a third
  party service being available. If it cannot be reached, the tool says
  so and still shows the local result.

## Project structure

```text
password-breach-checker/
  password_breach_checker.py
  README.md
  .gitignore
  tests/
    test_password_breach_checker.py
```

## Data and privacy notes

All examples and tests use synthetic passwords only. The project contains
no personal data and no secrets.
