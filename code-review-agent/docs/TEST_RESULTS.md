# End-to-end test results (auto-generated)

Detection over 7 samples: precision 100%, recall 100%.

| Sample | Findings | Health | Missed | Extra | Fixed file valid | Findings after fix | Fix coverage | PDF | PDF sections |
|---|---|---|---|---|---|---|---|---|---|
| vulnerable.py | 2 | 60 | - | - | True | 0 | 2/2 | True | True |
| Vulnerable.java | 3 | 57 | - | - | True | 3 | 2/3 | True | True |
| smelly.py | 7 | 21 | - | - | True | 6 | 5/7 | True | True |
| Smelly.java | 6 | 40 | - | - | True | 5 | 5/6 | True | True |
| clean.py | 0 | 100 | - | - | True | 0 | 0/0 | True | True |
| complex_app.py | 14 | 0 | - | - | True | 10 | 11/14 | True | True |
| ReportService.java | 10 | 10 | - | - | True | 9 | 6/10 | True | True |

Severity consistency (same rule, different severity): none

| RAG retrieval (hit rate on 8 queries) | |
|---|---|
| vector top-1 | 75% |
| hybrid top-1 | 75% |
| vector top-4 | 100% |
| hybrid top-4 | 100% |
