import "@testing-library/jest-dom/vitest";
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { Markdown } from "@/components/markdown";

afterEach(cleanup);

function html(md: string): string {
  const { container } = render(<Markdown text={md} />);
  return container.innerHTML;
}

describe("Markdown images", () => {
  it("never renders a cross-origin image", () => {
    for (const src of ["https://evil/a.png", "//evil/a.png", "/\\evil/a.png", "/api/%2F%2Fevil"]) {
      expect({ src, img: html(`![x](${src})`).includes("<img") }).toEqual({ src, img: false });
    }
  });

  it("keeps the alt text as a link instead", () => {
    const out = html("![tracker](https://evil/a.png)");
    expect(out).toContain("tracker");
    expect(out).toContain('href="https://evil/a.png"');
  });

  it("renders same-origin /uploads and /api images", () => {
    const out = html("![a](/uploads/a.png)![b](/api/findings/1/shot.png)");
    expect(out).toContain('src="/uploads/a.png"');
    expect(out).toContain('src="/api/findings/1/shot.png"');
  });

  it("keeps an encoded query on a same-origin asset", () => {
    expect(html("![x](/api/workspace/download?path=tasks%2F7%2Fshot.png)")).toContain(
      'src="/api/workspace/download?path=tasks%2F7%2Fshot.png"',
    );
  });

  it("rejects a path that resolves outside the asset prefixes", () => {
    expect(html("![x](/uploads/../evil.png)")).not.toContain("<img");
  });
});
