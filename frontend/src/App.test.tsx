import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import type { DashboardStats, User } from "./api";
import { AuthProvider } from "./auth";

type Handler = (init?: RequestInit) => { status?: number; body?: unknown };

function mockApi(routes: Record<string, Handler>) {
  const calls: { path: string; init?: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const key = `${(init?.method ?? "GET").toUpperCase()} ${url}`;
      calls.push({ path: key, init });
      const handler = routes[key];
      if (!handler) return new Response(JSON.stringify({ detail: `unmocked ${key}` }), { status: 500 });
      const { status = 200, body } = handler(init);
      return new Response(body === undefined ? null : JSON.stringify(body), { status });
    }),
  );
  return calls;
}

const user = (role: User["role"]): User => ({
  id: 1,
  email: `${role}@example.com`,
  role,
  is_active: true,
  created_at: "2026-01-01T00:00:00Z",
});

const stats = (over: Partial<DashboardStats> = {}): DashboardStats => ({
  generated_at: "2026-11-20T00:00:00Z",
  counts: { documents: 0, iocs: 0, nodes: 0, edges: 0, evidence: 0 },
  ioc_verdicts: { malicious: 0, suspicious: 0, benign: 0, example: 0, unknown: 0 },
  simulated_nodes: 0,
  simulated_documents: 0,
  ...over,
});

function renderApp() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("authentication", () => {
  it("shows the login form when there is no session and reports a failed sign-in", async () => {
    const calls = mockApi({
      "GET /api/me": () => ({ status: 401, body: { detail: "not authenticated" } }),
      "POST /api/auth/login": () => ({ status: 401, body: { detail: "invalid email or password" } }),
    });
    renderApp();
    await userEvent.type(await screen.findByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "wrong-password-1");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid email or password");
    const login = calls.find((c) => c.path === "POST /api/auth/login")!;
    expect(new Headers(login.init?.headers).get("X-TG-CSRF")).toBe("1");
  });

  it("signs in and then shows the dashboard", async () => {
    let signedIn = false;
    mockApi({
      "GET /api/me": () => (signedIn ? { body: user("viewer") } : { status: 401, body: { detail: "no" } }),
      "POST /api/auth/login": () => {
        signedIn = true;
        return { body: user("viewer") };
      },
      "GET /api/dashboard/stats": () => ({ body: stats() }),
    });
    renderApp();
    await userEvent.type(await screen.findByLabelText("Email"), "viewer@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "correct-horse-battery");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Dashboard" })).toBeInTheDocument();
  });
});

describe("navigation and roles", () => {
  it("hides admin pages from non-admins", async () => {
    mockApi({
      "GET /api/me": () => ({ body: user("analyst") }),
      "GET /api/dashboard/stats": () => ({ body: stats() }),
    });
    renderApp();
    await screen.findByRole("heading", { name: "Dashboard" });
    expect(screen.queryByRole("link", { name: "Users" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Audit log" })).not.toBeInTheDocument();
  });

  it("shows Users and Audit log to admins and each page loads from its API", async () => {
    mockApi({
      "GET /api/me": () => ({ body: user("admin") }),
      "GET /api/dashboard/stats": () => ({ body: stats() }),
      "GET /api/users": () => ({ body: [user("admin")] }),
      "GET /api/audit?limit=25&offset=0": () => ({
        body: { total: 1, limit: 25, offset: 0, items: [
          { id: 1, user_id: null, actor_email: "x@example.com", action: "auth.login_failed",
            target: null, ip: "127.0.0.1", detail: "<img src=x onerror=alert(1)>",
            timestamp: "2026-11-20T00:00:00Z" },
        ] },
      }),
    });
    renderApp();
    await userEvent.click(await screen.findByRole("link", { name: "Users" }));
    expect(await screen.findByRole("heading", { name: "Users" })).toBeInTheDocument();
    expect(await screen.findByText("admin@example.com", { selector: "td" })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("link", { name: "Audit log" }));
    expect(await screen.findByText("auth.login_failed")).toBeInTheDocument();
    // hostile text is rendered as inert text, never as markup
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("dashboard", () => {
  it("shows real counts, an empty-state note at zero, and no SIMULATED banner", async () => {
    mockApi({
      "GET /api/me": () => ({ body: user("viewer") }),
      "GET /api/dashboard/stats": () => ({ body: stats() }),
    });
    renderApp();
    expect(await screen.findByText("No data has been stored yet.")).toBeInTheDocument();
    expect(screen.queryByText(/SIMULATED/)).not.toBeInTheDocument();
  });

  it("renders returned counts and flags synthetic data", async () => {
    mockApi({
      "GET /api/me": () => ({ body: user("viewer") }),
      "GET /api/dashboard/stats": () => ({
        body: stats({
          counts: { documents: 3, iocs: 42, nodes: 50, edges: 17, evidence: 61 },
          ioc_verdicts: { malicious: 2, suspicious: 5, benign: 1, example: 4, unknown: 30 },
          simulated_nodes: 50,
          simulated_documents: 3,
        }),
      }),
    });
    renderApp();
    expect(await screen.findByText("42")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText(/SIMULATED data is included/)).toBeInTheDocument());
    expect(screen.queryByText("No data has been stored yet.")).not.toBeInTheDocument();
  });
});
