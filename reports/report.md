# SSH login attack report

## Summary

- **Log file:** `data/OpenSSH_2k.log`
- **Time range:** Dec 10 06:55:46 to Dec 10 11:04:45 (4.1 hours)
- **Source IPs seen:** 25
- **Findings:** 0 high, 10 medium, 3 low

**Key points**

- 23 IPs made 517 failed password attempts.
- The most active IP, 183.62.140.253, made 286 of them (55%).
- The most targeted username was `root` (368 failed attempts).
- No successful login came from an IP with many failed attempts (no sign of a compromised account from these rules).

**Events by type**

| event | count |
|---|---|
| failed_password | 517 |
| disconnect | 468 |
| invalid_user | 112 |
| accepted | 1 |

![Failed SSH passwords per 10 minutes](failed_attempts.png)

## Top 10 attacking IPs

| ip | failed_passwords | usernames | first_seen | last_seen | findings |
|---|---|---|---|---|---|
| 183.62.140.253 | 286 | 10 | Dec 10 10:54:29 | Dec 10 11:04:43 | brute_force, username_spraying |
| 187.141.143.180 | 80 | 28 | Dec 10 09:12:48 | Dec 10 09:20:02 | brute_force, username_spraying |
| 103.99.0.122 | 46 | 19 | Dec 10 09:11:21 | Dec 10 11:04:45 | brute_force, username_spraying |
| 112.95.230.3 | 26 | 3 | Dec 10 07:27:52 | Dec 10 07:28:51 | brute_force |
| 185.190.58.151 | 17 | 3 | Dec 10 09:07:58 | Dec 10 09:12:59 | brute_force |
| 5.188.10.180 | 17 | 6 | Dec 10 08:24:45 | Dec 10 08:26:24 | brute_force, username_spraying |
| 123.235.32.19 | 7 | 1 | Dec 10 07:32:27 | Dec 10 07:34:23 | brute_force |
| 119.4.203.64 | 6 | 1 | Dec 10 10:14:01 | Dec 10 10:14:13 | brute_force |
| 52.80.34.196 | 5 | 3 | Dec 10 07:07:45 | Dec 10 10:21:09 | none |
| 60.2.12.12 | 5 | 1 | Dec 10 10:04:54 | Dec 10 10:05:22 | brute_force |

## Findings by severity

### High (0)

None.

### Medium (10)

| rule | ip | details |
|---|---|---|
| brute_force | 103.99.0.122 | 30 failed passwords within 10 min (46 in total) |
| brute_force | 112.95.230.3 | 26 failed passwords within 10 min (26 in total) |
| brute_force | 183.62.140.253 | 279 failed passwords within 10 min (286 in total) |
| brute_force | 185.190.58.151 | 17 failed passwords within 10 min (17 in total) |
| brute_force | 187.141.143.180 | 80 failed passwords within 10 min (80 in total) |
| brute_force | 5.188.10.180 | 17 failed passwords within 10 min (17 in total) |
| username_spraying | 103.99.0.122 | 19 different usernames tried (most tried: admin, user, root, support, 1234) |
| username_spraying | 183.62.140.253 | 10 different usernames tried (most tried: root, oracle, dff, zhangyan, test) |
| username_spraying | 187.141.143.180 | 28 different usernames tried (most tried: root, oracle, magnos, deploy, redhat) |
| username_spraying | 5.188.10.180 | 6 different usernames tried (most tried: admin, default, 1234, 0, guest) |

### Low (3)

| rule | ip | details |
|---|---|---|
| brute_force | 119.4.203.64 | 6 failed passwords within 10 min (6 in total) |
| brute_force | 123.235.32.19 | 7 failed passwords within 10 min (7 in total) |
| brute_force | 60.2.12.12 | 5 failed passwords within 10 min (5 in total) |

## Detection settings

- Brute force: at least 5 failed passwords from one IP within 10 minutes (low if under 10, medium if 10 or more)
- Username spraying: one IP trying at least 5 different usernames (medium)
- Success after failures: a successful login after at least 5 failed passwords from the same IP (high)
