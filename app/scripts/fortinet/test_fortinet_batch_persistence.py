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
    save_advisory_records,
)


def main():
    collector = FortinetCollector()

    # fetch() is still intentionally limited
    # to the first 10 RSS advisories
    records = collector.fetch()

    print(
        f"Collector returned {len(records)} records."
    )

    with SessionLocal() as db:
        advisories = save_advisory_records(
            db,
            records,
        )

        print(
            f"Saved {len(advisories)} advisories."
        )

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

        print("\nADVISORIES:")

        stored_advisories = db.scalars(
            select(Advisory).order_by(
                Advisory.advisory_id
            )
        ).all()

        for advisory in stored_advisories:
            print(
                advisory.advisory_id,
                advisory.cvss,
                advisory.severity,
            )


if __name__ == "__main__":
    main()