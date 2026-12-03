import numpy as np
from scipy import stats

rng = np.random.default_rng(0)
x = np.arange(10, dtype=float)
y = 2.5 * x + 1.0 + rng.normal(scale=1.5, size=x.size)  # true slope 2.5, intercept 1.0, plus noise

result = stats.linregress(x, y)
print(f"slope: {result.slope:.4f}")
