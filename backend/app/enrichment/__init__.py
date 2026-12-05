"""Optional enrichment of indicators with outside data.

Providers are pluggable, cached, rate-limited and attributed. Their answers are *external data*: stored
with the provider name and a timestamp, shown separately from observed facts, and never used to set a
verdict automatically."""
