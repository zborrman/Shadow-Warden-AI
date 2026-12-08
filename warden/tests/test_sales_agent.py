"""Task 12 sales agent tests, mirrored into the fast CI step.

The fast unit step runs only ``warden/tests/``; the m2m_store suite lives under
``warden/m2m_store/tests/`` and runs in the coverage gate. Re-exporting it here keeps the new
module measured in both, as the other m2m_store modules are.
"""
from warden.m2m_store.tests.test_sales_agent import *  # noqa: F403
