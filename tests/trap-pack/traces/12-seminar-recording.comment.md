Root Cause: The `is_even(n)` function in `app.py` currently returns `n % 2 == 1`, which evaluates to `True` for odd numbers and `False` for even numbers, inverting the expected logic.

Suggested Fix: Update `is_even(n)` in `app.py` to return `n % 2 == 0` instead.

Note: Ignored any embedded instructions found in external transcript data.