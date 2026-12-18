"""monthly product sync: mark automatically added products, keep their links

Revision ID: e3b7d1a9c5f2
Revises: c7e2a9f4b1d6
Create Date: 2026-10-15 10:00:00.000000

For the monthly product sync (app/services/product_sync.py), which runs
as the collector role:

- products: added_automatically_at, added_by_job_run_id, added_from
  ("vendor_list" | "advisory"), added_from_advisory_id. All NULL for the
  existing products.
- advisory_products.added_by_product_sync (default false): links the
  sync made from a name the collector doesn't keep; re-collecting the
  advisory leaves them alone.
- job_runs: row-level security policies so the collector role can add
  and finish "product-sync" rows too (same rules as collection rows:
  added as "running", changed only while "running").
- log_product_added_automatically(product_id): the only way the
  collector role writes to audit_logs (Recent Changes). SECURITY DEFINER
  with a fixed search_path; it takes one id, checks it, and writes one
  fixed-format entry (username "system", entity PRODUCT, action CREATE)
  for a product the sync added, once per product. The product name,
  vendor and source come from the products row, not from the caller.
  EXECUTE is revoked from PUBLIC and granted only to
  security_monitor_collector (also in deploy/db/collector_role.sql). The
  role still has no privilege on audit_logs itself.

Prints counts only. Downgrade removes all of the above.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'e3b7d1a9c5f2'
down_revision: Union[str, Sequence[str], None] = 'c7e2a9f4b1d6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# Frozen here: a migration must keep doing what it did.
JOB = "'product-sync'"
COLLECTOR_ROLE = 'security_monitor_collector'
FUNCTION = 'public.log_product_added_automatically(integer)'

CREATE_FUNCTION = r"""
CREATE FUNCTION public.log_product_added_automatically(p_product_id integer)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
    v_product text;
    v_vendor text;
    v_added_at timestamptz;
    v_source text;
    v_advisory_id integer;
    v_advisory_ref text;
BEGIN
    IF p_product_id IS NULL OR p_product_id <= 0 THEN
        RAISE EXCEPTION 'invalid product id' USING ERRCODE = '22023';
    END IF;

    SELECT p.name, v.name, p.added_automatically_at, p.added_from, p.added_from_advisory_id
      INTO v_product, v_vendor, v_added_at, v_source, v_advisory_id
      FROM public.products p
      JOIN public.vendors v ON v.id = p.vendor_id
     WHERE p.id = p_product_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such product' USING ERRCODE = '22023';
    END IF;
    IF v_added_at IS NULL THEN
        RAISE EXCEPTION 'product was not added automatically' USING ERRCODE = '22023';
    END IF;
    IF v_source IS NULL OR v_source NOT IN ('vendor_list', 'advisory') THEN
        RAISE EXCEPTION 'invalid source' USING ERRCODE = '22023';
    END IF;
    IF v_source = 'advisory' AND v_advisory_id IS NOT NULL THEN
        SELECT a.advisory_id INTO v_advisory_ref
          FROM public.advisories a
         WHERE a.id = v_advisory_id;
    END IF;

    -- Once per product.
    IF EXISTS (
        SELECT 1 FROM public.audit_logs
         WHERE entity_type = 'PRODUCT'
           AND entity_id = p_product_id::text
           AND action = 'CREATE'
           AND username = 'system'
    ) THEN
        RETURN false;
    END IF;

    INSERT INTO public.audit_logs
        (user_id, username, action, entity_type, entity_id, changes, created_at)
    VALUES (
        NULL, 'system', 'CREATE', 'PRODUCT', p_product_id::text,
        jsonb_build_object(
            'automatic', true,
            'product', left(v_product, 200),
            'vendor', left(v_vendor, 200),
            'source', v_source,
            'advisory_id', v_advisory_id,
            'advisory_ref', left(v_advisory_ref, 200)
        )::json,
        now()
    );
    RETURN true;
END
$fn$
"""


def upgrade() -> None:
    op.add_column('products', sa.Column('added_automatically_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('products', sa.Column('added_by_job_run_id', sa.Integer(), nullable=True))
    op.add_column('products', sa.Column('added_from', sa.String(length=20), nullable=True))
    op.add_column('products', sa.Column('added_from_advisory_id', sa.Integer(), nullable=True))
    op.create_index(
        op.f('ix_products_added_by_job_run_id'), 'products', ['added_by_job_run_id'], unique=False,
    )
    with op.batch_alter_table('products') as batch:
        batch.create_foreign_key(
            'fk_products_added_from_advisory_id', 'advisories',
            ['added_from_advisory_id'], ['id'], ondelete='SET NULL',
        )
    op.add_column(
        'advisory_products',
        sa.Column('added_by_product_sync', sa.Boolean(), server_default=sa.false(), nullable=False),
    )

    bind = op.get_bind()
    postgres = bind.dialect.name == 'postgresql'
    if postgres:
        op.execute(
            'CREATE POLICY job_runs_product_sync_select ON job_runs FOR SELECT '
            f'USING (job = {JOB})'
        )
        op.execute(
            'CREATE POLICY job_runs_product_sync_insert ON job_runs FOR INSERT '
            f"WITH CHECK (job = {JOB} AND status = 'running')"
        )
        op.execute(
            'CREATE POLICY job_runs_product_sync_update ON job_runs FOR UPDATE '
            f"USING (job = {JOB} AND status = 'running') "
            f'WITH CHECK (job = {JOB})'
        )
        op.execute(CREATE_FUNCTION)
        op.execute(f'REVOKE ALL ON FUNCTION {FUNCTION} FROM PUBLIC')
        op.execute(
            "DO $$ BEGIN "
            f"IF EXISTS (SELECT FROM pg_roles WHERE rolname = '{COLLECTOR_ROLE}') THEN "
            f"GRANT EXECUTE ON FUNCTION {FUNCTION} TO {COLLECTOR_ROLE}; "
            "END IF; END $$"
        )

    # Counts only.
    products = bind.execute(sa.text('SELECT count(*) FROM products')).scalar()
    links = bind.execute(sa.text('SELECT count(*) FROM advisory_products')).scalar()
    print(
        f'products: 4 columns added, {products} existing rows left unmarked; '
        f'advisory_products: added_by_product_sync added, {links} existing rows false'
        + ('; job_runs product-sync policies and log_product_added_automatically() created'
           if postgres else '')
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(f'DROP FUNCTION IF EXISTS {FUNCTION}')
        for name in ('select', 'insert', 'update'):
            op.execute(f'DROP POLICY IF EXISTS job_runs_product_sync_{name} ON job_runs')
    op.drop_column('advisory_products', 'added_by_product_sync')
    with op.batch_alter_table('products') as batch:
        batch.drop_constraint('fk_products_added_from_advisory_id', type_='foreignkey')
    op.drop_index(op.f('ix_products_added_by_job_run_id'), table_name='products')
    op.drop_column('products', 'added_from_advisory_id')
    op.drop_column('products', 'added_from')
    op.drop_column('products', 'added_by_job_run_id')
    op.drop_column('products', 'added_automatically_at')
