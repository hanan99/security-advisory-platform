from datetime import datetime, timezone

from app.models.advisory import (
    AdvisoryRecord,
    ProductImpact,
)


def main():
    advisory = AdvisoryRecord(
        vendor="Fortinet",

        advisory_id="FG-IR-26-160",

        title=(
            "FGFM Authentication Weakening "
            "via CLI Configuration"
        ),

        description=(
            "Authentication bypass vulnerability."
        ),

        cves=[
            "CVE-2026-70468",
        ],

        products=[
            ProductImpact(
                name="FortiManager",

                affected_versions=[
                    "FortiManager 7.6.1",
                    "FortiManager >=7.4.3|<=7.4.5",
                    "FortiManager >=7.2.5|<=7.2.9",
                ],

                not_affected_versions=[
                    "FortiManager-7.6.2",
                    "FortiManager-7.4.6",
                    "FortiManager-7.2.10",
                ],

                remediation=(
                    "FortiManager 7.6: Upgrade to 7.6.2 or above\n"
                    "FortiManager 7.4: Upgrade to 7.4.6 or above\n"
                    "FortiManager 7.2: Upgrade to 7.2.10 or above"
                ),
            ),
        ],

        cvss=7.3,
        severity="High",

        published_at=datetime(
            2026,
            8,
            12,
            tzinfo=timezone.utc,
        ),

        source_url=(
            "https://fortiguard.fortinet.com/"
            "psirt/FG-IR-26-160"
        ),

        source_type="rss",

        collected_at=datetime.now(
            timezone.utc
        ),
    )

    print(
        advisory.model_dump()
    )


if __name__ == "__main__":
    main()