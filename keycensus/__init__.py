"""keycensus: a census of every cryptographic key, certificate and protocol you own."""

import warnings as _warnings

__version__ = "0.27.0"

# Some long-lived roots (old Apple and government CAs among them) have a serial number of zero or below, which
# RFC 5280 disallows. cryptography warns on every access to such a certificate; keycensus records it on the
# asset instead (extra.serial_not_positive), so the warning is only noise in a scan's output.
_warnings.filterwarnings("ignore", message="Parsed a serial number which wasn't positive")
