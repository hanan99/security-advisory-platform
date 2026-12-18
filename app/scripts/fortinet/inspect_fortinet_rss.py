import feedparser


RSS_URL = "https://fortiguard.fortinet.com/rss/ir.xml"


def main():
    feed = feedparser.parse(RSS_URL)

    # Look specifically at FG-IR-26-158
    for entry in feed.entries:
        link = entry.get("link", "")

        if "FG-IR-26-158" not in link:
            continue

        print("ENTRY KEYS:")
        print(entry.keys())

        print("\n" + "=" * 80)

        for key, value in entry.items():
            print(f"\n{key.upper()}:")
            print(value)


if __name__ == "__main__":
    main()