"""Cards with a list in a fixed-height box that scrolls inside itself
(vendor page: products, clients; advisory page: description, affected
products), so the page stays short; "Show all" grows the box to the full
list."""

import reflex as rx

# Every box's height: the same on both pages. Lower on narrow screens,
# where the vendor page stacks its cards and the clients should still
# start on the first screen.
LIST_BOX_PX = 380
LIST_BOX_NARROW_PX = 308
LIST_BOX_HEIGHT = rx.breakpoints(
    initial=f"{LIST_BOX_NARROW_PX}px",
    md=f"{LIST_BOX_PX}px",
)


def list_card_header(
    title: str,
    count,
    has_more,
    expanded,
    on_toggle,
    *extra: rx.Component,
) -> rx.Component:
    """"Title (count)" (just the title when count is None) and, when the
    box hides something, Show all/less; any extra controls (e.g. "Add
    product") on the right."""
    return rx.hstack(
        rx.heading(
            *((title,) if count is None else (title, " (", count, ")")),
            size="5",
        ),

        rx.hstack(
            rx.cond(
                has_more,
                rx.button(
                    rx.cond(
                        expanded,
                        "Show less",
                        "Show all",
                    ),
                    on_click=on_toggle,
                    variant="ghost",
                    size="2",
                ),
                rx.fragment(),
            ),
            *extra,
            spacing="4",
            align="center",
        ),

        justify="between",
        align="center",
        wrap="wrap",
        width="100%",
    )


def scroll_box(
    *children: rx.Component,
    expanded,
    height=LIST_BOX_HEIGHT,
    **props,
) -> rx.Component:
    """The list's box: `height` at most (it scrolls inside itself),
    the full list when expanded. Two boxes rather than rx.cond on the
    height, so `height` can be an rx.breakpoints value."""

    def box(max_height) -> rx.Component:
        return rx.box(
            *children,
            max_height=max_height,
            overflow_y="auto",
            padding_right="8px",
            width="100%",
            **props,
        )

    return rx.cond(expanded, box("none"), box(height))


def _sticky_header_cell(name: str | rx.Component) -> rx.Component:
    # Stays in view while the rows scroll under it.
    return rx.table.column_header_cell(
        name,
        white_space="nowrap",
        position="sticky",
        top="0",
        z_index="1",
        background="var(--color-panel-solid)",
    )


def scroll_table(
    headers: list[str | rx.Component],
    rows: rx.Component,
    *,
    scroll,
    height=LIST_BOX_HEIGHT,
    **props,
) -> rx.Component:
    """A table in the same kind of box: while `scroll` is true it's
    `height` tall and its own scroll area scrolls down through the rows
    (headers stay in view); otherwise it's as tall as its rows, so a
    short list leaves no empty box. It always scrolls sideways inside
    itself on a narrow screen (the page never does). Dropdowns in the
    rows (Radix Select) open over the page, not cut off by the box.
    A header is its text, or a component (e.g. a column menu)."""

    def table(table_height) -> rx.Component:
        return rx.table.root(
            rx.table.header(
                rx.table.row(
                    *(_sticky_header_cell(name) for name in headers)
                )
            ),
            rx.table.body(rows),
            height=table_height,
            width="100%",
            max_width="100%",
            # Visible sideways scrollbar when wider than its card
            # (assets/theme.css).
            class_name="wide-table",
            **props,
        )

    return rx.cond(scroll, table(height), table("auto"))
