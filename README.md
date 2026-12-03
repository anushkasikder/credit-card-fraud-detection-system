# Credit Card Fraud Detection System (Prototype)

 Front end: HTML/CSS/JavaScript. Back end: Python + SQLite.

## What to install
Only **Python 3.8 or newer** (https://www.python.org/downloads/). No pip packages are needed.

## How to run
1. Put `app.py` and `index.html` in the same folder.
2. Open a terminal in that folder and run `python app.py` (or `py app.py` / `python3 app.py`).
3. Open http://localhost:8000 in your browser. Stop the server with Ctrl+C.

The database `fraud.db` is created automatically. To wipe all data, stop the server and delete `fraud.db`.

## Login
 How to log in:

User:Any ID (1-20 letters, digits, `_` `.` `-`). No password. | Submit Transaction, My Alerts |
Admin: Predefined password `admin@123` | Fraud Analyst, Watchlist, Analysis |

Access is enforced on the server: a user cannot open admin pages or call admin APIs, and an admin cannot submit transactions. Logins are kept in memory, so restarting the server logs everyone out.

## Cards held by the bank (for testing)
Any other 16-digit card number is registered automatically as an active account on its first transaction.
Card numbers accept only 16 digits; merchant IDs are 3-15 letters/digits; account numbers look like ACC1001.

## Detection rules (risk score 0-100)
| Rule | Score |
|---|---|
| Unusual amount (over 3x the card's average, or Rs.50000+) | +40 |
| City differs from the card's last transaction (same country) | +30 |
| Country differs from the card's last transaction (abrupt international change) | +50 |
| International transaction (country is not India) above Rs.20000. Smaller international transactions are approved like national ones, unless the location changes abruptly (rules above) | +40 |
| More than 4 transactions with the same card within 2 minutes | +60 |
| Card, merchant or account is on the watchlist | +60 |

**False-positive memory:** when the analyst marks a case as False Positive, the same transaction (same card, merchant, city and country, with an amount not higher than the cleared one) is approved at once next time instead of being held again. A watchlist match is never auto-approved.

Decision: 0-29 Approve, 30-69 Hold for verification, 70+ Decline. Hold and Decline both create a case for the analyst.

## Tabs
- **Submit Transaction** (user) - submit a transaction and get the decision.
- **My Alerts** (user) - enter the card number, answer Genuine / Not Genuine (Not Genuine blocks the card).
- **Fraud Analyst** (admin) - review suspicious cases (highest risk first), mark Confirmed Fraud / False Positive.
- **Watchlist** - add or remove suspicious cards, merchants and accounts.
- **Analysis** - total, approved, declined, suspicious, confirmed fraud, total suspicious amount, plus a transaction log.

## Hosting on GitHub
Upload `app.py`, `index.html`, `README.md`, then paste the repo link into a .txt file named with your topic acronym (e.g. `CCFDS.txt`).
