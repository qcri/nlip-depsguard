import numpy as np
from scipy import stats

rng = np.random.default_rng(0)
x = np.arange(10, dtype=float)
y = 2.5 * x + 1.0 + rng.normal(scale=2.0, size=x.size)  # true slope 2.5, intercept 1.0, noise sd 2.0

result = stats.linregress(x, y)
print(f"slope: {result.slope:.4f}")
