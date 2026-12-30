// The database export/import handler skips dashboard-password re-auth for
// CLI requests. It must verify the CLI token value, not just the presence
// of the header: an arbitrary x-9r-cli-token value previously bypassed the
// password check entirely, exposing the full export (provider credentials
// and API keys included) to anyone who could reach the handler.
import { describe, it, expect, vi, beforeEach } from "vitest";

const mocks = vi.hoisted(() => ({
  exportDb: vi.fn(),
  importDb: vi.fn(),
  getSettings: vi.fn(),
  verifyDashboardPassword: vi.fn(),
  getConsistentMachineId: vi.fn(),
}));

vi.mock("next/server", () => ({
  NextResponse: {
    json: vi.fn((body, init) => ({ status: init?.status || 200, body })),
  },
}));

vi.mock("@/lib/localDb", () => ({
  exportDb: mocks.exportDb,
  importDb: mocks.importDb,
  getSettings: mocks.getSettings,
}));

vi.mock("@/lib/network/outboundProxy", () => ({
  applyOutboundProxyEnv: vi.fn(),
}));

vi.mock("@/lib/auth/dashboardSession", () => ({
  verifyDashboardPassword: mocks.verifyDashboardPassword,
}));

vi.mock("@/shared/utils/machineId", () => ({
  getConsistentMachineId: mocks.getConsistentMachineId,
}));

const { GET, POST } = await import("../../src/app/api/settings/database/route.js");

function request(headers = {}, body) {
  return {
    headers: new Headers(headers),
    json: async () => body || {},
  };
}

describe("settings database CLI token verification", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.exportDb.mockResolvedValue({ settings: {} });
    mocks.importDb.mockResolvedValue(undefined);
    mocks.getSettings.mockResolvedValue({});
    mocks.verifyDashboardPassword.mockResolvedValue(false);
    mocks.getConsistentMachineId.mockResolvedValue("real-cli-token");
  });

  it("rejects export with an arbitrary CLI token header and no password", async () => {
    const response = await GET(request({ "x-9r-cli-token": "anything" }));

    expect(response.status).toBe(401);
    expect(mocks.exportDb).not.toHaveBeenCalled();
  });

  it("rejects import with an arbitrary CLI token header and no password", async () => {
    const response = await POST(request({ "x-9r-cli-token": "anything" }, { settings: {} }));

    expect(response.status).toBe(401);
    expect(mocks.importDb).not.toHaveBeenCalled();
  });

  it("allows export with the real CLI token", async () => {
    const response = await GET(request({ "x-9r-cli-token": "real-cli-token" }));

    expect(response.status).toBe(200);
    expect(mocks.exportDb).toHaveBeenCalled();
  });

  it("allows export with a correct dashboard password and no CLI token", async () => {
    mocks.verifyDashboardPassword.mockResolvedValue(true);

    const response = await GET(request({ "x-9r-password": "correct" }));

    expect(response.status).toBe(200);
    expect(mocks.exportDb).toHaveBeenCalled();
  });
});
