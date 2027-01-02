import i18n from "../i18n";
import { browserSummary } from "../components/useragent";

const t = i18n.t.bind(i18n);

describe("browserSummary", () => {
  it("names the browser and the system", () => {
    expect(browserSummary("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0", t)).toBe("Firefox on Windows");
    expect(browserSummary("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", t)).toBe("Chrome on Linux");
    expect(browserSummary("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", t)).toBe("Safari on macOS");
    expect(browserSummary("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0", t)).toBe("Edge on Windows");
    expect(browserSummary("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", t)).toBe("Safari on iOS");
  });

  it("leaves an unknown agent as it is", () => {
    expect(browserSummary("curl/8.5.0", t)).toBe("curl/8.5.0");
  });
});
