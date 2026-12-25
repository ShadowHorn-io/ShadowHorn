import React, { useState, useContext } from "react";
import { useNavigate } from "react-router-dom";
import { setAuth } from "../utils/auth";
import { ThemeContext } from "../contexts/ThemeContext";
import logo from "../assets/logo.png";

const API_BASE = import.meta.env.VITE_API_URL ?? "http://localhost:5000";

const Login = ({ onLogin }) => {
  const { theme } = useContext(ThemeContext);
  const isDark = theme === "dark";

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const [mustChangePassword, setMustChangePassword] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [token, setToken] = useState("");

  const navigate = useNavigate();

  const handleLogin = async (e) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Invalid credentials");
        setLoading(false);
        return;
      }
      if (data.must_change_password) {
        setToken(data.token);
        setCurrentPassword(password);
        setMustChangePassword(true);
        setLoading(false);
        return;
      }
      setAuth(data.token, data.username);
      onLogin();
      navigate("/dashboard");
    } catch {
      setError("Unable to reach backend server");
      setLoading(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setError("");
    if (newPassword.length < 8) {
      setError("Password must be at least 8 characters");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Password update failed");
        setLoading(false);
        return;
      }
      setAuth(data.token, username);
      onLogin();
      navigate("/dashboard");
    } catch {
      setError("Unable to reach backend server");
      setLoading(false);
    }
  };

  const mutedCls = isDark ? "text-zinc-400" : "text-zinc-500";
  const labelCls = `block text-[12px] font-medium mb-1.5 ${isDark ? "text-zinc-300" : "text-zinc-700"}`;
  const inputCls = isDark
    ? "w-full h-9 px-3 rounded-md border bg-[#16181f] border-[#262934] text-zinc-100 placeholder-zinc-500 text-[13px] focus:outline-none focus:border-zinc-500"
    : "w-full h-9 px-3 rounded-md border bg-white border-zinc-300 text-zinc-900 placeholder-zinc-400 text-[13px] focus:outline-none focus:border-zinc-500";
  const primaryBtnCls = isDark
    ? "w-full h-9 rounded-md bg-zinc-100 text-zinc-950 hover:bg-white text-[13px] font-medium transition cursor-pointer disabled:opacity-40"
    : "w-full h-9 rounded-md bg-zinc-900 text-white hover:bg-zinc-800 text-[13px] font-medium transition cursor-pointer disabled:opacity-40";

  if (mustChangePassword) {
    return (
      <div className="min-h-screen app-shell flex items-center justify-center p-4">
        <div className="app-surface rounded-lg p-7 w-full max-w-[380px] space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2 mb-3">
              <img src={logo} alt="ShadowHorn" className="w-6 h-6 rounded-md object-cover" />
              <span className="font-semibold text-[14px]">ShadowHorn</span>
            </div>
            <h1 className="text-lg font-semibold tracking-tight">Update password</h1>
            <p className={`text-[13px] ${mutedCls}`}>
              Set a new password (minimum 8 characters) before accessing the workspace.
            </p>
          </div>

          <form onSubmit={handleChangePassword} className="space-y-4">
            <div>
              <label className={labelCls}>New password</label>
              <input
                type="password"
                className={inputCls}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                autoFocus
              />
            </div>

            <div>
              <label className={labelCls}>Confirm new password</label>
              <input
                type="password"
                className={inputCls}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
              />
            </div>

            {error && <p className="text-[12px] text-red-400">{error}</p>}

            <button type="submit" disabled={loading} className={primaryBtnCls}>
              {loading ? "Updating..." : "Save password"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen app-shell flex items-center justify-center p-4">
      <div className="w-full max-w-[380px] space-y-4">
        <div className="app-surface rounded-lg p-7 space-y-5">
          <div>
            <div className="flex items-center gap-2.5 mb-4">
              <img src={logo} alt="ShadowHorn" className="w-7 h-7 rounded-md object-cover" />
              <span className="font-semibold text-[15px] tracking-tight">ShadowHorn</span>
            </div>
            <h1 className="text-lg font-semibold tracking-tight">Sign in to workspace</h1>
            <p className={`text-[13px] mt-0.5 ${mutedCls}`}>
              OSINT, Attack Surface &amp; Threat Intelligence Workbench
            </p>
          </div>

          <form onSubmit={handleLogin} className="space-y-4" autoComplete="off">
            <div>
              <label className={labelCls}>Username</label>
              <input
                type="text"
                className={inputCls}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="shadowhorn"
                autoFocus
              />
            </div>

            <div>
              <label className={labelCls}>Password</label>
              <input
                type="password"
                className={inputCls}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
              />
            </div>

            {error && (
              <div className="px-3 py-2 rounded-md border border-red-500/30 bg-red-500/10 text-red-400 text-[12px]">
                {error}
              </div>
            )}

            <button type="submit" disabled={loading} className={primaryBtnCls}>
              {loading ? "Signing in..." : "Sign in"}
            </button>
          </form>

          <div
            className={`pt-4 border-t text-[12px] leading-relaxed ${
              isDark ? "border-[#20222b] text-zinc-400" : "border-zinc-200 text-zinc-500"
            }`}
          >
            Default user: <span className="font-mono font-medium">shadowhorn</span>. Installed via CLI? Run{" "}
            <code
              className={`px-1.5 py-0.5 rounded font-mono text-[11px] border ${
                isDark ? "bg-[#16181f] border-[#262934] text-zinc-200" : "bg-zinc-100 border-zinc-200 text-zinc-800"
              }`}
            >
              shadowhorn creds --reveal
            </code>
            .
          </div>
        </div>

        <p className={`text-center text-[11px] ${mutedCls}`}>
          ShadowHorn &middot; Local Self-Hosted Instance
        </p>
      </div>
    </div>
  );
};

export default Login;
