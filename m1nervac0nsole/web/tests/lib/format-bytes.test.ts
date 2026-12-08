// @vitest-environment node
import { describe, expect, it } from "vitest";

import { formatBytes } from "@/lib/format-bytes";

describe("formatBytes", () => {
  it("steps to the next unit instead of printing 1024.0", () => {
    expect(formatBytes(1048575)).toBe("1.0 MB");
    expect(formatBytes(1023.96 * 1024)).toBe("1.0 MB");
    expect(formatBytes(1024 ** 3 - 1)).toBe("1.0 GB");
  });

  it("keeps the usual sizes", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1.0 KB");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(1048576)).toBe("1.0 MB");
    expect(formatBytes(1023 * 1024)).toBe("1023.0 KB");
  });
});
