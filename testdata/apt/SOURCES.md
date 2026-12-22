# apt candidate examples

## Public archive metadata

Retrieved on 2026-12-16 at 10:03 UTC by HTTPS, once per file. The first six
entries of `headers.json` preserve the following fields in file order, including
spaces before single-digit hours. The fields are Origin, Label, Suite, Codename,
Date and, where present, Valid-Until. Only bookworm-security had Valid-Until.

| Header key | InRelease |
| --- | --- |
| noble | <https://archive.ubuntu.com/ubuntu/dists/noble/InRelease> |
| noble-security | <https://security.ubuntu.com/ubuntu/dists/noble-security/InRelease> |
| noble-updates | <https://archive.ubuntu.com/ubuntu/dists/noble-updates/InRelease> |
| bookworm | <https://deb.debian.org/debian/dists/bookworm/InRelease> |
| bookworm-security | <https://security.debian.org/debian-security/dists/bookworm-security/InRelease> |
| bookworm-updates | <https://deb.debian.org/debian/dists/bookworm-updates/InRelease> |

Only public identifiers and dates from Ubuntu and Debian are recorded. These
fields contain no licence declaration. No package contents, package lists,
signatures, keys or third-party code are included. No licence for an archive
or its packages is inferred here. The examples and expected results are
original test data. The source distribution's LICENSE and NOTICE apply to
the project's own work.

## Derived inputs

- `security-short-validity`, `security-no-expiry` and `security-bad-expiry`
  change only Valid-Until of bookworm-security to an earlier deadline, an
  absent field and an invalid value respectively.
- `updates-old`, `updates-bad-date` and `updates-no-date` change only Date of
  noble-updates to an earlier day, an invalid value and an absent field.
- `vendor` is a fictional third-party source. All installed packages, status
  values and offers are synthetic. The future and seven-day cases move the
  observation time while keeping the original dates.

## Reading cases.json offline

Each case has its own UTC clock (`now`), system, installed package and indexes.
Each key of `indexes` names a raw text entry in `headers.json`. Its array lists
all versions offered for the installed name and architecture in a readable
index. An empty array means no matching row. A null value means a header
without an index. An absent key means neither file is present. The examples
assume release, security and updates are required for this system.

`expect_pockets` classifies the headers by origin and suite independently of
date validity. `expect.packages` describes the target, with omitted reason
lists normalized to empty arrays. `expect.properties` gives the complete set of
candidate and hold properties for this package as string values. Absence of
a version or pocket means it must not be reported. A hold does not remove
an offer. These are observations of available versions, not an installation
plan or a test of archive signatures.
