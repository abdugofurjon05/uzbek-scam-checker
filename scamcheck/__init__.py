"""Uzbek scam message checker."""
import os

# The model is small, so one maths thread is plenty. Without this, numpy and scipy
# reserve memory for every CPU thread and can crash when Windows is low on memory.
# Must run before numpy is imported.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
