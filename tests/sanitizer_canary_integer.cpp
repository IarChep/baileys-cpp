// Compiled with the integer sanitizers that src/sctp and src/voip get
// (baileys_integer_sanitize_sources): an unannotated unsigned wrap here must
// be reported.
int integerCanary(unsigned value) { return static_cast<int>((value + 1u) & 1u); }
