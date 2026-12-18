from sqlalchemy import func, select

from app.collectors.fortinet import FortinetCollector
from app.db.models import (
    Advisory,
    AdvisoryCVE,
    AdvisoryProduct,
    CVE,
    Product,
    Vendor,
)
from app.db.session import SessionLocal
from app.services.advisory_persistence import (
    save_advisory_record,
)


ADVISORY_ID = "FG-IR-26-160"


def main():
    collector = FortinetCollector()

    # --------------------------------------------------
    # Fetch + normalize one real Fortinet advisory
    # --------------------------------------------------

    xml_data = collector._fetch_cvrf_xml(
        ADVISORY_ID
    )

    record = collector._parse_cvrf_xml(
        xml_data
    )

    # --------------------------------------------------
    # Save it
    # --------------------------------------------------

    with SessionLocal() as db:
        advisory = save_advisory_record(
            db,
            record,
        )
        
        db.commit()
        db.refresh(advisory)

        print("=" * 80)
        print(
            "Saved advisory DB ID:",
            advisory.id,
        )

        print(
            "Advisory ID:",
            advisory.advisory_id,
        )

        # --------------------------------------------------
        # Table counts
        # --------------------------------------------------

        print("\nTABLE COUNTS:")

        models = [
            Vendor,
            Advisory,
            CVE,
            Product,
            AdvisoryCVE,
            AdvisoryProduct,
        ]

        for model in models:
            count = db.scalar(
                select(
                    func.count()
                ).select_from(model)
            )

            print(
                f"{model.__tablename__}:",
                count,
            )

        # --------------------------------------------------
        # Inspect stored relationships
        # --------------------------------------------------

        stored_advisory = db.scalar(
            select(Advisory).where(
                Advisory.advisory_id
                == ADVISORY_ID
            )
        )

        if stored_advisory is None:
            raise RuntimeError(
                "Advisory was not found after saving"
            )

        print("\nSTORED DATA:")

        print(
            "Vendor:",
            stored_advisory.vendor.name,
        )

        print(
            "CVEs:",
            [
                link.cve.cve_id
                for link
                in stored_advisory.cve_links
            ],
        )

        print("Products:")

        for link in stored_advisory.product_links:
            print(
                f"  - {link.product.name}"
            )

            print(
                "    affected:",
                link.affected_versions,
            )

            print(
                "    not affected:",
                link.not_affected_versions,
            )

            print(
                "    status:",
                link.status,
            )


if __name__ == "__main__":
    main()