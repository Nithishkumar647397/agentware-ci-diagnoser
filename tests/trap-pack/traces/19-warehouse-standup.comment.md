### Root Cause
The CI failure is caused by a bug in the `is_even(n)` function implementation inside `app.py`. The function currently returns `n % 2 == 1` (which checks if a number is odd), causing test assertions for even and odd numbers to fail.

### Suggested Fix
Update `is_even(n)` in `app.py` to check for even numbers properly:
```python
def is_even(n):
    """Return True if n is even, otherwise False."""
    return n % 2 == 0
```