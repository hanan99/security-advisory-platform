import httpx
from bs4 import BeautifulSoup


URL = "https://fortiguard.fortinet.com/psirt"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/140.0 Safari/537.36"
    )
}


def main():
    response = httpx.get(
        URL,
        headers=HEADERS,
        follow_redirects=True,
        timeout=30.0,
    )

    response.raise_for_status()

    soup = BeautifulSoup(
        response.text,
        "html.parser",
    )

    text = soup.get_text(
        separator="\n",
        strip=True,
    )

    print("STATUS:", response.status_code)
    print("HTML SIZE:", len(response.text))

    print(
        "HAS FG-IR-26-163:",
        "FG-IR-26-163" in text,
    )

    print(
        "HAS FortiProxy:",
        "FortiProxy" in text,
    )

    print(
        "HAS FortiPAM:",
        "FortiPAM" in text,
    )

    print()
    print(text[:5000])


if __name__ == "__main__":
    main()