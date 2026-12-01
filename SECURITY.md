# Security policy

## Reporting a vulnerability

Please don't open a public issue for security problems. Report them privately through GitHub instead: open the Security tab and click "Report a vulnerability", or use [this link](https://github.com/joshuavanderpoll/I2P-B32-Generator/security/advisories/new).

Tell me what you found, how to reproduce it and which version you used. I try to reply within a week.

## Supported versions

Only the latest release gets fixes.

## What counts

I want to hear about:

- anything that makes generated keys weaker than they should be, like bad randomness or keys that can be predicted
- private keys ending up where they shouldn't, like logs or files other users can read
- problems with the release workflow or the published binaries

Long prefixes taking a long time to find is expected and not a vulnerability.

## Keeping your keys safe

`privkey.dat` is the private key of your I2P destination. Anyone who has a copy can host your address. Don't commit it, don't paste it in issues, and keep backups somewhere only you can read.
