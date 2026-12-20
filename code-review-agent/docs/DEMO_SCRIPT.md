# Final demonstration: three samples

Start: `python -m streamlit run app.py`. For each sample choose the language, paste or upload, click Analyze.

| # | Sample | Complexity | Expected result (offline) |
|---|---|---|---|
| 1 | sample_code/vulnerable.py | Simple | 2 findings (SQL injection Critical line 7, hardcoded secret High line 3), health 60. Verify fix: 2 before, 0 after |
| 2 | sample_code/ReportService.java | Medium | 10 findings (SQL injection, hardcoded secret, SHA-1, complexity, empty catch, wildcard imports, printStackTrace, string ==), health 10 |
| 3 | sample_code/complex_app.py | Complex | 14 findings across 9 security rules and 5 quality rules, health 0 |

For each: show section 2 (scores, Security/Quality filter), section 3 (wrong line, corrected code or example fix), section 4 (PR summary), download the **PDF report**, then ask the assistant "What errors are in my code?" and "Why is F01 dangerous?".
Close with docs/TEST_RESULTS.md (precision/recall, retrieval hit rate) and the limitations slide.
