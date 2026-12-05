import { lazy, Suspense, useState } from "react";
import { Navigate, NavLink, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth";
import AnalyticsPage from "./pages/AnalyticsPage";
import AnalystPage from "./pages/AnalystPage";
import AttackPage from "./pages/AttackPage";
import AuditPage from "./pages/AuditPage";
import Dashboard from "./pages/Dashboard";
import DocumentDetailPage from "./pages/DocumentDetailPage";
import DocumentsPage from "./pages/DocumentsPage";
import IndicatorDetailPage from "./pages/IndicatorDetailPage";
import IndicatorsPage from "./pages/IndicatorsPage";
import LabPage from "./pages/LabPage";
import LearnPage from "./pages/LearnPage";
import LessonPage from "./pages/LessonPage";
import LoginPage from "./pages/LoginPage";
import ReportDetailPage from "./pages/ReportDetailPage";
import ReportsPage from "./pages/ReportsPage";
import UsersPage from "./pages/UsersPage";
import { applyTheme, getTheme, type Theme } from "./theme";

// Cytoscape is large and only the Graph page needs it, so that page loads on demand.
const GraphPage = lazy(() => import("./pages/GraphPage"));

const linkClass = ({ isActive }: { isActive: boolean }) =>
  `rounded-md px-3 py-1.5 text-sm font-medium ${
    isActive
      ? "bg-slate-200 text-slate-900 dark:bg-slate-800 dark:text-white"
      : "text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-900"
  }`;

function Shell() {
  const { user, logout } = useAuth();
  const [theme, setTheme] = useState<Theme>(getTheme());
  if (!user) return null;

  const toggleTheme = () => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    applyTheme(next);
    setTheme(next);
  };

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 dark:border-slate-800">
        <div className="mx-auto flex max-w-6xl items-center gap-6 px-4 py-3">
          <span className="font-semibold tracking-tight">ThreatGraph AI</span>
          <nav className="flex flex-1 gap-1" aria-label="Main">
            <NavLink to="/" end className={linkClass}>
              Dashboard
            </NavLink>
            <NavLink to="/documents" className={linkClass}>
              Documents
            </NavLink>
            <NavLink to="/indicators" className={linkClass}>
              Indicators
            </NavLink>
            <NavLink to="/graph" className={linkClass}>
              Graph
            </NavLink>
            <NavLink to="/analytics" className={linkClass}>
              Analytics
            </NavLink>
            <NavLink to="/attack" className={linkClass}>
              ATT&amp;CK
            </NavLink>
            <NavLink to="/reports" className={linkClass}>
              Reports
            </NavLink>
            <NavLink to="/learn" className={linkClass}>
              Learn
            </NavLink>
            {(user.role === "admin" || user.role === "analyst") && (
              <NavLink to="/analyst" className={linkClass}>
                Analyst
              </NavLink>
            )}
            {user.role === "admin" && (
              <>
                <NavLink to="/users" className={linkClass}>
                  Users
                </NavLink>
                <NavLink to="/audit" className={linkClass}>
                  Audit log
                </NavLink>
              </>
            )}
          </nav>
          <span className="hidden text-sm text-slate-500 sm:inline">
            {user.email} · {user.role}
          </span>
          <button
            onClick={toggleTheme}
            className="rounded-md border border-slate-300 px-2.5 py-1 text-sm dark:border-slate-700"
          >
            {theme === "dark" ? "Light mode" : "Dark mode"}
          </button>
          <button
            onClick={() => void logout()}
            className="rounded-md border border-slate-300 px-2.5 py-1 text-sm dark:border-slate-700"
          >
            Sign out
          </button>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-4 py-6">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/documents" element={<DocumentsPage />} />
          <Route path="/documents/:id" element={<DocumentDetailPage />} />
          <Route
            path="/graph"
            element={
              <Suspense fallback={<p className="text-slate-500">Loading graph…</p>}>
                <GraphPage />
              </Suspense>
            }
          />
          <Route path="/analytics" element={<AnalyticsPage />} />
          <Route path="/attack" element={<AttackPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/reports/:id" element={<ReportDetailPage />} />
          <Route path="/learn" element={<LearnPage />} />
          <Route path="/learn/lessons/:slug" element={<LessonPage />} />
          <Route path="/learn/labs/:n" element={<LabPage />} />
          {(user.role === "admin" || user.role === "analyst") && (
            <Route path="/analyst" element={<AnalystPage />} />
          )}
          <Route path="/indicators" element={<IndicatorsPage />} />
          <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
          {user.role === "admin" && <Route path="/users" element={<UsersPage />} />}
          {user.role === "admin" && <Route path="/audit" element={<AuditPage />} />}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}

export default function App() {
  const { user, loading } = useAuth();
  if (loading) return <p className="p-8 text-slate-500">Loading…</p>;
  return user ? <Shell /> : <LoginPage />;
}
