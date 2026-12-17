"""
Parser factory.

This module selects the appropriate parser based on the
detected firewall vendor.
"""

from audit_workbench.firewall.parsers.cisco import CiscoParser
from audit_workbench.firewall.parsers.barracuda import BarracudaParser
from audit_workbench.firewall.parsers.fortigate import FortigateParser
from audit_workbench.firewall.parsers.watchguard import WatchGuardParser


class ParserFactory:
    """
    Factory for parser selection.
    """

    @staticmethod
    def get_parser(vendor: str) -> FortigateParser | CiscoParser | WatchGuardParser | BarracudaParser:
        """
        Return the parser associated with a vendor.

        Args:
            vendor: Detected vendor name.

        Returns:
            Parser instance.

        Raises:
            ValueError: Unsupported vendor.
        """

        if vendor == "fortigate":
            return FortigateParser()
        if vendor == "cisco":
            return CiscoParser()
        if vendor == "watchguard":
            return WatchGuardParser()
        if vendor == "barracuda":
            return BarracudaParser()

        raise ValueError(f"No configuration parser is available for detected vendor: {vendor}.")
