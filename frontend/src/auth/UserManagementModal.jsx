import React, { useState, useEffect, useCallback, useMemo } from "react";
import {
  Alert,
  Avatar,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  IconButton,
  InputAdornment,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AdminPanelSettingsIcon from "@mui/icons-material/AdminPanelSettings";
import SecurityIcon from "@mui/icons-material/Security";
import CheckCircleIcon from "@mui/icons-material/CheckCircle";
import BlockIcon from "@mui/icons-material/Block";
import HourglassEmptyIcon from "@mui/icons-material/HourglassEmpty";
import RefreshIcon from "@mui/icons-material/Refresh";
import SearchIcon from "@mui/icons-material/Search";
import EditIcon from "@mui/icons-material/Edit";
import CloseIcon from "@mui/icons-material/Close";
import FilterListIcon from "@mui/icons-material/FilterList";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import WarningAmberIcon from "@mui/icons-material/WarningAmber";
import FolderSharedIcon from "@mui/icons-material/FolderShared";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";
import { useAuth } from "./AuthContext.jsx";
import { api } from "../utils/api.js";

const VALID_ROLES = [
  {
    value: "admin",
    label: "ADMIN",
    title: "System Administrator (Full Oversight)",
    color: "#ff6565",
    bg: "rgba(255, 101, 101, 0.12)",
    border: "rgba(255, 101, 101, 0.3)",
  },
  {
    value: "examiner",
    label: "EXAMINER",
    title: "Lead Forensic Examiner (Manage Cases & Evidence)",
    color: "#3dffae",
    bg: "rgba(61, 255, 174, 0.12)",
    border: "rgba(61, 255, 174, 0.3)",
  },
  {
    value: "investigator",
    label: "INVESTIGATOR",
    title: "Forensic Investigator (Analyze & Verify)",
    color: "#2dd4bf",
    bg: "rgba(45, 212, 191, 0.12)",
    border: "rgba(45, 212, 191, 0.3)",
  },
  {
    value: "analyst",
    label: "ANALYST",
    title: "DFIR Analyst (Read & Analyze)",
    color: "#38bdf8",
    bg: "rgba(56, 189, 248, 0.12)",
    border: "rgba(56, 189, 248, 0.3)",
  },
  {
    value: "viewer",
    label: "VIEWER",
    title: "Audit & Compliance Reviewer (Read-Only)",
    color: "#f6b84a",
    bg: "rgba(246, 184, 74, 0.12)",
    border: "rgba(246, 184, 74, 0.3)",
  },
];

function getRoleConfig(roleName) {
  const clean = (roleName || "viewer").toLowerCase();
  const match = VALID_ROLES.find((r) => r.value === clean);
  return match || {
    value: clean,
    label: clean.toUpperCase(),
    title: clean.toUpperCase(),
    color: "#8fa89d",
    bg: "#0d1e16",
    border: "rgba(61, 255, 174, 0.1)",
  };
}

async function extractApiErrorMessage(err, fallback = "Operation failed.") {
  if (err && typeof err.json === "function") {
    try {
      const errData = await err.json();
      if (errData?.detail) {
        if (typeof errData.detail === "string") return errData.detail;
        if (Array.isArray(errData.detail)) {
          return errData.detail.map((d) => d.msg || JSON.stringify(d)).join("; ");
        }
      }
    } catch {}
  }
  if (err?.status === 403) return "Access Forbidden: Administrator privileges required.";
  if (err?.status === 404) return "User account record not found.";
  if (err?.status === 400) return "Invalid request: The action failed server validation rules.";
  if (err?.status === 422) return "Validation Error: Invalid input parameters.";
  if (err?.message) return err.message;
  return fallback;
}

export default function UserManagementModal({ open, onClose, availableCases = [] }) {
  const { currentUser, addAuditLog } = useAuth();
  const isAdmin = currentUser?.role === "ADMIN" || currentUser?.raw_role === "admin";

  const [users, setUsers] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [actionInProgress, setActionInProgress] = useState({}); // { [userId]: 'activating' | 'deactivating' | 'role' | 'cases' }

  // Search & Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all"); // "all" | "pending" | "active"
  const [roleFilter, setRoleFilter] = useState("all"); // "all" | "admin" | "examiner" | "investigator" | "analyst" | "viewer"

  // Case Scope Editor Dialog
  const [editingCaseUser, setEditingCaseUser] = useState(null);
  const [selectedCases, setSelectedCases] = useState([]);
  const [isSavingCases, setIsSavingCases] = useState(false);

  // Deactivation Confirmation Dialog
  const [confirmDeactivateUser, setConfirmDeactivateUser] = useState(null);

  // Derive known case options from available cases or standard set
  const caseOptions = useMemo(() => {
    const list = (availableCases || []).map((c) => c.case_number || c.id).filter(Boolean);
    const standard = ["CASE-DEMO", "CASE-001", "CASE-002", "CASE-003"];
    return Array.from(new Set([...list, ...standard])).sort();
  }, [availableCases]);

  // Fetch Users from Backend GET /api/admin/users
  const fetchUsers = useCallback(async () => {
    if (!isAdmin) return;
    setIsLoading(true);
    setErrorMessage("");

    try {
      const res = await api("/api/admin/users?limit=250");
      const data = await res.json();
      if (Array.isArray(data)) {
        setUsers(data);
      } else {
        setErrorMessage("Unexpected data format returned by server.");
      }
    } catch (err) {
      console.error("Failed to fetch admin users:", err);
      const msg = await extractApiErrorMessage(err, "Failed to load practitioner directory.");
      setErrorMessage(msg);
    } finally {
      setIsLoading(false);
    }
  }, [isAdmin]);

  // Trigger fetch when modal opens
  useEffect(() => {
    if (open && isAdmin) {
      fetchUsers();
      setSuccessMessage("");
      setErrorMessage("");
    }
  }, [open, isAdmin, fetchUsers]);

  // Auto-clear success messages after 5 seconds
  useEffect(() => {
    if (successMessage) {
      const timer = setTimeout(() => setSuccessMessage(""), 5000);
      return () => clearTimeout(timer);
    }
  }, [successMessage]);

  // Approve / Activate Account via PATCH /api/admin/users/{user_id}
  const handleApproveUser = async (user) => {
    if (!user?.id) return;
    setActionInProgress((prev) => ({ ...prev, [user.id]: "activating" }));
    setErrorMessage("");
    setSuccessMessage("");

    try {
      const res = await api(`/api/admin/users/${user.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_active: true }),
      });
      const updatedUser = await res.json();

      // Update local state with authoritative server response
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updatedUser : u)));
      setSuccessMessage(`Account @${user.username} (${user.full_name || user.username}) has been approved and activated.`);

      if (typeof addAuditLog === "function") {
        addAuditLog(
          "ADMIN_USER_ACTIVATED",
          "USER_MANAGEMENT",
          user.username,
          `Approved and activated account @${user.username} with role ${updatedUser.role.toUpperCase()}`
        );
      }
    } catch (err) {
      console.error("Failed to activate user:", err);
      const msg = await extractApiErrorMessage(err, `Failed to approve account @${user.username}.`);
      setErrorMessage(msg);
    } finally {
      setActionInProgress((prev) => {
        const next = { ...prev };
        delete next[user.id];
        return next;
      });
    }
  };

  // Deactivate Account via PATCH /api/admin/users/{user_id}
  const handleConfirmDeactivate = async () => {
    const user = confirmDeactivateUser;
    if (!user?.id) return;

    setActionInProgress((prev) => ({ ...prev, [user.id]: "deactivating" }));
    setConfirmDeactivateUser(null);
    setErrorMessage("");
    setSuccessMessage("");

    try {
      const res = await api(`/api/admin/users/${user.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_active: false }),
      });
      const updatedUser = await res.json();

      // Update local state with authoritative server response
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updatedUser : u)));
      setSuccessMessage(`Account @${user.username} has been deactivated. Active sessions revoked.`);

      if (typeof addAuditLog === "function") {
        addAuditLog(
          "ADMIN_USER_DEACTIVATED",
          "USER_MANAGEMENT",
          user.username,
          `Deactivated account @${user.username} and terminated active sessions`
        );
      }
    } catch (err) {
      console.error("Failed to deactivate user:", err);
      const msg = await extractApiErrorMessage(err, `Failed to deactivate account @${user.username}.`);
      setErrorMessage(msg);
    } finally {
      setActionInProgress((prev) => {
        const next = { ...prev };
        delete next[user.id];
        return next;
      });
    }
  };

  // Change Role via PATCH /api/admin/users/{user_id}
  const handleRoleChange = async (user, newRole) => {
    if (!user?.id || !newRole) return;
    const cleanRole = newRole.toLowerCase();
    if (user.role?.toLowerCase() === cleanRole) return;

    setActionInProgress((prev) => ({ ...prev, [user.id]: "role" }));
    setErrorMessage("");
    setSuccessMessage("");

    try {
      const res = await api(`/api/admin/users/${user.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role: cleanRole }),
      });
      const updatedUser = await res.json();

      // Update local state with authoritative server response
      setUsers((prev) => prev.map((u) => (u.id === user.id ? updatedUser : u)));
      setSuccessMessage(`Updated role for @${user.username} to ${updatedUser.role.toUpperCase()}.`);

      if (typeof addAuditLog === "function") {
        addAuditLog(
          "ADMIN_ROLE_UPDATED",
          "USER_MANAGEMENT",
          user.username,
          `Updated role for @${user.username} from ${user.role?.toUpperCase()} to ${updatedUser.role.toUpperCase()}`
        );
      }
    } catch (err) {
      console.error("Failed to update role:", err);
      const msg = await extractApiErrorMessage(err, `Failed to update role for @${user.username}.`);
      setErrorMessage(msg);
    } finally {
      setActionInProgress((prev) => {
        const next = { ...prev };
        delete next[user.id];
        return next;
      });
    }
  };

  // Open Case Assignment Editor
  const handleOpenCaseEditor = (user) => {
    setEditingCaseUser(user);
    setSelectedCases(Array.isArray(user.assigned_cases) ? [...user.assigned_cases] : []);
  };

  // Save Case Assignments via PATCH /api/admin/users/{user_id}
  const handleSaveCases = async () => {
    if (!editingCaseUser?.id) return;
    setIsSavingCases(true);
    setErrorMessage("");
    setSuccessMessage("");

    try {
      const res = await api(`/api/admin/users/${editingCaseUser.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assigned_cases: selectedCases }),
      });
      const updatedUser = await res.json();

      // Update local state with authoritative server response
      setUsers((prev) => prev.map((u) => (u.id === editingCaseUser.id ? updatedUser : u)));
      setSuccessMessage(`Updated case access scope for @${editingCaseUser.username}.`);
      setEditingCaseUser(null);

      if (typeof addAuditLog === "function") {
        addAuditLog(
          "ADMIN_CASES_ASSIGNED",
          "USER_MANAGEMENT",
          editingCaseUser.username,
          `Updated assigned cases for @${editingCaseUser.username}: [${(updatedUser.assigned_cases || []).join(", ")}]`
        );
      }
    } catch (err) {
      console.error("Failed to update case assignments:", err);
      const msg = await extractApiErrorMessage(err, `Failed to update case assignments for @${editingCaseUser.username}.`);
      setErrorMessage(msg);
    } finally {
      setIsSavingCases(false);
    }
  };

  // Filtered and Sorted Users
  const filteredUsers = useMemo(() => {
    let result = [...users];

    // Status Filter
    if (statusFilter === "pending") {
      result = result.filter((u) => !u.is_active);
    } else if (statusFilter === "active") {
      result = result.filter((u) => u.is_active);
    }

    // Role Filter
    if (roleFilter !== "all") {
      result = result.filter((u) => (u.role || "").toLowerCase() === roleFilter.toLowerCase());
    }

    // Search Query (Username, Email, Full Name)
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase().trim();
      result = result.filter(
        (u) =>
          (u.username || "").toLowerCase().includes(q) ||
          (u.email || "").toLowerCase().includes(q) ||
          (u.full_name || "").toLowerCase().includes(q)
      );
    }

    return result;
  }, [users, statusFilter, roleFilter, searchQuery]);

  // Statistics
  const totalCount = users.length;
  const pendingCount = users.filter((u) => !u.is_active).length;
  const activeCount = users.filter((u) => u.is_active).length;

  // Non-Admin Access Denied Shield
  if (!isAdmin) {
    return (
      <Dialog open={open} onClose={onClose} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ bgcolor: "#08140f", color: "#ff6565", p: 2, borderBottom: "1px solid rgba(255, 101, 101, 0.2)" }}>
          <Stack direction="row" spacing={1} alignItems="center">
            <BlockIcon sx={{ color: "#ff6565", fontSize: 20 }} />
            <Typography variant="subtitle1" sx={{ fontWeight: 800 }}>
              Access Forbidden
            </Typography>
          </Stack>
        </DialogTitle>
        <DialogContent sx={{ bgcolor: "#050f0b", p: 3 }}>
          <Alert severity="error" sx={{ bgcolor: "rgba(255, 101, 101, 0.12)", color: "#ff8585", border: "1px solid rgba(255, 101, 101, 0.3)" }}>
            Access to user management and role governance requires verified Administrator privileges.
          </Alert>
        </DialogContent>
        <DialogActions sx={{ bgcolor: "#08140f", p: 1.5 }}>
          <Button onClick={onClose} variant="contained" sx={{ bgcolor: "#3dffae", color: "#020806", fontWeight: 800 }}>
            Close
          </Button>
        </DialogActions>
      </Dialog>
    );
  }

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="lg"
      fullWidth
      aria-labelledby="user-mgmt-dialog-title"
    >
      {/* Modal Header */}
      <DialogTitle
        id="user-mgmt-dialog-title"
        sx={{
          bgcolor: "#08140f",
          color: "#3dffae",
          p: 2.2,
          borderBottom: "1px solid rgba(61, 255, 174, 0.12)",
        }}
      >
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Stack direction="row" spacing={1.5} alignItems="center">
            <Box
              sx={{
                width: 36,
                height: 36,
                borderRadius: "8px",
                bgcolor: "rgba(61, 255, 174, 0.1)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                border: "1px solid rgba(61, 255, 174, 0.25)",
              }}
            >
              <AdminPanelSettingsIcon sx={{ color: "#3dffae", fontSize: 22 }} />
            </Box>
            <Box>
              <Typography variant="subtitle1" component="h2" sx={{ fontWeight: 800, color: "#eefaf4", fontSize: 16 }}>
                PERSONNEL ACCESS & ROLE GOVERNANCE CONSOLE
              </Typography>
              <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
                Role-Based Access Control (RBAC) • Account Activation & Case Scope Enforcement
              </Typography>
            </Box>
          </Stack>

          <Stack direction="row" spacing={1} alignItems="center">
            <Button
              size="small"
              variant="outlined"
              onClick={fetchUsers}
              disabled={isLoading}
              startIcon={isLoading ? <CircularProgress size={14} sx={{ color: "#3dffae" }} /> : <RefreshIcon sx={{ fontSize: 16 }} />}
              sx={{
                borderColor: "rgba(61, 255, 174, 0.25)",
                color: "#3dffae",
                fontSize: 11,
                fontWeight: 700,
                textTransform: "none",
                "&:hover": { borderColor: "#3dffae", bgcolor: "rgba(61, 255, 174, 0.08)" },
              }}
            >
              {isLoading ? "Refreshing..." : "Refresh"}
            </Button>
            <IconButton
              size="small"
              onClick={onClose}
              aria-label="Close user management console"
              sx={{ color: "#8fa89d", "&:hover": { color: "#3dffae" } }}
            >
              <CloseIcon sx={{ fontSize: 18 }} />
            </IconButton>
          </Stack>
        </Stack>
      </DialogTitle>

      {/* Modal Main Content */}
      <DialogContent sx={{ bgcolor: "#050f0b", p: { xs: 2, sm: 2.5 } }}>
        {/* Prominent Pending Registrations Alert Banner */}
        {pendingCount > 0 && (
          <Paper
            role="alert"
            sx={{
              p: 1.8,
              mb: 2.2,
              bgcolor: "rgba(246, 184, 74, 0.08)",
              border: "1px solid rgba(246, 184, 74, 0.35)",
              borderRadius: "10px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 1.5,
            }}
          >
            <Stack direction="row" spacing={1.5} alignItems="center">
              <Box
                sx={{
                  width: 32,
                  height: 32,
                  borderRadius: "50%",
                  bgcolor: "rgba(246, 184, 74, 0.2)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                }}
              >
                <HourglassEmptyIcon sx={{ color: "#f6b84a", fontSize: 18 }} />
              </Box>
              <Box>
                <Typography variant="subtitle2" sx={{ fontWeight: 800, color: "#f6b84a", fontSize: 13 }}>
                  {pendingCount} Pending Registration Request{pendingCount > 1 ? "s" : ""} Awaiting Review
                </Typography>
                <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
                  New practitioners are registered with inactive status until approved by an administrator.
                </Typography>
              </Box>
            </Stack>

            <Button
              size="small"
              variant="contained"
              onClick={() => setStatusFilter("pending")}
              sx={{
                bgcolor: "#f6b84a",
                color: "#020806",
                fontWeight: 800,
                fontSize: 11,
                "&:hover": { bgcolor: "#ffd078" },
              }}
            >
              Filter Pending Approvals ({pendingCount})
            </Button>
          </Paper>
        )}

        {/* Dynamic Feedback Alerts */}
        {errorMessage && (
          <Alert
            severity="error"
            role="alert"
            onClose={() => setErrorMessage("")}
            sx={{
              mb: 2,
              bgcolor: "rgba(255, 101, 101, 0.12)",
              color: "#ff8585",
              border: "1px solid rgba(255, 101, 101, 0.3)",
              fontSize: 12,
              "& .MuiAlert-icon": { color: "#ff6565" },
            }}
          >
            {errorMessage}
          </Alert>
        )}

        {successMessage && (
          <Alert
            severity="success"
            role="status"
            onClose={() => setSuccessMessage("")}
            sx={{
              mb: 2,
              bgcolor: "rgba(61, 255, 174, 0.12)",
              color: "#3dffae",
              border: "1px solid rgba(61, 255, 174, 0.3)",
              fontSize: 12,
              "& .MuiAlert-icon": { color: "#3dffae" },
            }}
          >
            {successMessage}
          </Alert>
        )}

        {/* Toolbar: Metrics & Status Tabs */}
        <Stack
          direction={{ xs: "column", sm: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "stretch", sm: "center" }}
          spacing={1.5}
          sx={{ mb: 2 }}
        >
          {/* Status Filter Chips */}
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap">
            <Chip
              label={`All Personnel (${totalCount})`}
              onClick={() => setStatusFilter("all")}
              variant={statusFilter === "all" ? "filled" : "outlined"}
              sx={{
                height: 28,
                fontSize: 11,
                fontWeight: 800,
                bgcolor: statusFilter === "all" ? "rgba(61, 255, 174, 0.15)" : "#08140f",
                color: statusFilter === "all" ? "#3dffae" : "#8fa89d",
                borderColor: statusFilter === "all" ? "#3dffae" : "rgba(61, 255, 174, 0.15)",
                cursor: "pointer",
              }}
            />
            <Chip
              label={`Pending Approvals (${pendingCount})`}
              onClick={() => setStatusFilter("pending")}
              variant={statusFilter === "pending" ? "filled" : "outlined"}
              icon={<HourglassEmptyIcon sx={{ fontSize: "14px !important", color: statusFilter === "pending" ? "#f6b84a" : "#8fa89d" }} />}
              sx={{
                height: 28,
                fontSize: 11,
                fontWeight: 800,
                bgcolor: statusFilter === "pending" ? "rgba(246, 184, 74, 0.2)" : "#08140f",
                color: statusFilter === "pending" ? "#f6b84a" : "#8fa89d",
                borderColor: statusFilter === "pending" ? "#f6b84a" : "rgba(61, 255, 174, 0.15)",
                cursor: "pointer",
              }}
            />
            <Chip
              label={`Active Accounts (${activeCount})`}
              onClick={() => setStatusFilter("active")}
              variant={statusFilter === "active" ? "filled" : "outlined"}
              icon={<CheckCircleIcon sx={{ fontSize: "14px !important", color: statusFilter === "active" ? "#3dffae" : "#8fa89d" }} />}
              sx={{
                height: 28,
                fontSize: 11,
                fontWeight: 800,
                bgcolor: statusFilter === "active" ? "rgba(61, 255, 174, 0.15)" : "#08140f",
                color: statusFilter === "active" ? "#3dffae" : "#8fa89d",
                borderColor: statusFilter === "active" ? "#3dffae" : "rgba(61, 255, 174, 0.15)",
                cursor: "pointer",
              }}
            />
          </Stack>

          {/* Search & Role Filter */}
          <Stack direction="row" spacing={1} alignItems="center">
            <TextField
              size="small"
              placeholder="Search user, email, name..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchIcon sx={{ color: "#52685e", fontSize: 16 }} />
                  </InputAdornment>
                ),
                endAdornment: searchQuery ? (
                  <InputAdornment position="end">
                    <IconButton size="small" onClick={() => setSearchQuery("")} sx={{ color: "#52685e", p: 0.2 }}>
                      <CloseIcon sx={{ fontSize: 14 }} />
                    </IconButton>
                  </InputAdornment>
                ) : null,
              }}
              sx={{
                minWidth: { xs: "100%", sm: 220 },
                bgcolor: "#08140f",
                borderRadius: "6px",
                "& .MuiOutlinedInput-root": {
                  fontSize: 11.5,
                  color: "#eefaf4",
                  "& fieldset": { borderColor: "rgba(61, 255, 174, 0.15)" },
                  "&:hover fieldset": { borderColor: "#3dffae" },
                },
              }}
            />

            <FormControl size="small" sx={{ minWidth: 120 }}>
              <Select
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
                displayEmpty
                sx={{
                  bgcolor: "#08140f",
                  borderRadius: "6px",
                  fontSize: 11.5,
                  fontWeight: 700,
                  color: "#3dffae",
                  fontFamily: "JetBrains Mono",
                  "& fieldset": { borderColor: "rgba(61, 255, 174, 0.15)" },
                }}
              >
                <MenuItem value="all">ALL ROLES</MenuItem>
                <MenuItem value="admin">ADMIN</MenuItem>
                <MenuItem value="examiner">EXAMINER</MenuItem>
                <MenuItem value="investigator">INVESTIGATOR</MenuItem>
                <MenuItem value="analyst">ANALYST</MenuItem>
                <MenuItem value="viewer">VIEWER</MenuItem>
              </Select>
            </FormControl>
          </Stack>
        </Stack>

        {/* Personnel Directory Table */}
        <TableContainer
          sx={{
            border: "1px solid rgba(61, 255, 174, 0.14)",
            borderRadius: "10px",
            bgcolor: "#050f0b",
            maxHeight: 520,
            overflowY: "auto",
          }}
        >
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow
                sx={{
                  "& th": {
                    bgcolor: "#08140f",
                    color: "#8fa89d",
                    fontWeight: 800,
                    fontSize: 11,
                    letterSpacing: "0.04em",
                    borderBottom: "1px solid rgba(61, 255, 174, 0.15)",
                    py: 1.2,
                  },
                }}
              >
                <TableCell>Personnel</TableCell>
                <TableCell>Email & Username</TableCell>
                <TableCell>Assigned Role</TableCell>
                <TableCell>Account Status</TableCell>
                <TableCell>Case Access Scope</TableCell>
                <TableCell align="right">Administrative Actions</TableCell>
              </TableRow>
            </TableHead>

            <TableBody>
              {isLoading && users.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} sx={{ textAlign: "center", py: 6, borderColor: "transparent" }}>
                    <CircularProgress size={28} sx={{ color: "#3dffae", mb: 1.5 }} />
                    <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 12 }}>
                      Loading verified practitioner directory from server...
                    </Typography>
                  </TableCell>
                </TableRow>
              ) : filteredUsers.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} sx={{ textAlign: "center", py: 5, borderColor: "transparent" }}>
                    <InfoOutlinedIcon sx={{ color: "#52685e", fontSize: 32, mb: 1 }} />
                    <Typography variant="subtitle2" sx={{ color: "#8fa89d", fontWeight: 700 }}>
                      No personnel records match the current filters.
                    </Typography>
                    {(searchQuery || statusFilter !== "all" || roleFilter !== "all") && (
                      <Button
                        size="small"
                        onClick={() => {
                          setSearchQuery("");
                          setStatusFilter("all");
                          setRoleFilter("all");
                        }}
                        sx={{ mt: 1, color: "#3dffae", fontSize: 11, textTransform: "none" }}
                      >
                        Reset All Filters
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ) : (
                filteredUsers.map((u) => {
                  const isSelf = u.id === currentUser?.id || u.username === currentUser?.username;
                  const roleConfig = getRoleConfig(u.role);
                  const isBusy = Boolean(actionInProgress[u.id]);
                  const isPending = !u.is_active;

                  return (
                    <TableRow
                      key={u.id}
                      hover
                      sx={{
                        bgcolor: isPending
                          ? "rgba(246, 184, 74, 0.03)"
                          : isSelf
                          ? "rgba(61, 255, 174, 0.03)"
                          : "inherit",
                        "& td": {
                          borderColor: "rgba(61, 255, 174, 0.06)",
                          fontSize: 12,
                          py: 1.2,
                        },
                      }}
                    >
                      {/* Column 1: Personnel Avatar & Full Name */}
                      <TableCell>
                        <Stack direction="row" spacing={1.2} alignItems="center">
                          <Avatar
                            sx={{
                              width: 28,
                              height: 28,
                              fontSize: 11.5,
                              fontWeight: 800,
                              bgcolor: roleConfig.color,
                              color: "#020806",
                            }}
                          >
                            {(u.full_name?.[0] || u.username?.[0] || "U").toUpperCase()}
                          </Avatar>
                          <Box>
                            <Stack direction="row" spacing={0.8} alignItems="center">
                              <Typography variant="body2" sx={{ fontWeight: 700, color: "#eefaf4", fontSize: 12.5 }}>
                                {u.full_name || u.username}
                              </Typography>
                              {isSelf && (
                                <Chip
                                  size="small"
                                  label="You"
                                  sx={{
                                    height: 16,
                                    fontSize: 8.5,
                                    fontWeight: 800,
                                    bgcolor: "rgba(61, 255, 174, 0.15)",
                                    color: "#3dffae",
                                    border: "1px solid rgba(61, 255, 174, 0.3)",
                                  }}
                                />
                              )}
                            </Stack>
                            <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10 }}>
                              ID #{u.id} • Registered: {u.created_at ? new Date(u.created_at).toLocaleDateString() : "—"}
                            </Typography>
                          </Box>
                        </Stack>
                      </TableCell>

                      {/* Column 2: Email & Username */}
                      <TableCell>
                        <Typography sx={{ color: "#eefaf4", fontSize: 11.5, fontFamily: "JetBrains Mono" }}>
                          {u.email}
                        </Typography>
                        <Typography variant="caption" sx={{ color: "#52685e", fontSize: 10.5, fontFamily: "JetBrains Mono" }}>
                          @{u.username}
                        </Typography>
                      </TableCell>

                      {/* Column 3: Assigned Role Select */}
                      <TableCell>
                        <FormControl size="small" variant="standard" sx={{ minWidth: 120 }}>
                          <Select
                            value={(u.role || "viewer").toLowerCase()}
                            disabled={isBusy || (isSelf && u.role?.toLowerCase() === "admin")}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                            sx={{
                              color: roleConfig.color,
                              fontWeight: 800,
                              fontSize: 11,
                              fontFamily: "JetBrains Mono",
                              bgcolor: roleConfig.bg,
                              border: `1px solid ${roleConfig.border}`,
                              borderRadius: "4px",
                              px: 0.8,
                              py: 0.2,
                              "& .MuiSelect-select": { py: 0.2 },
                              "&:before, &:after": { display: "none" },
                              "&.Mui-disabled": { opacity: 0.8 },
                            }}
                          >
                            {VALID_ROLES.map((r) => (
                              <MenuItem key={r.value} value={r.value}>
                                <Stack direction="row" spacing={1} alignItems="center">
                                  <span style={{ color: r.color, fontWeight: 800 }}>{r.label}</span>
                                </Stack>
                              </MenuItem>
                            ))}
                          </Select>
                        </FormControl>
                      </TableCell>

                      {/* Column 4: Account Status */}
                      <TableCell>
                        {u.is_active ? (
                          <Chip
                            size="small"
                            icon={<CheckCircleIcon sx={{ fontSize: "12px !important", color: "#3dffae" }} />}
                            label="ACTIVE"
                            sx={{
                              height: 20,
                              fontSize: 9.5,
                              fontWeight: 800,
                              fontFamily: "JetBrains Mono",
                              bgcolor: "rgba(61, 255, 174, 0.1)",
                              color: "#3dffae",
                              border: "1px solid rgba(61, 255, 174, 0.3)",
                            }}
                          />
                        ) : (
                          <Chip
                            size="small"
                            icon={<HourglassEmptyIcon sx={{ fontSize: "12px !important", color: "#f6b84a" }} />}
                            label="PENDING APPROVAL"
                            sx={{
                              height: 20,
                              fontSize: 9,
                              fontWeight: 800,
                              fontFamily: "JetBrains Mono",
                              bgcolor: "rgba(246, 184, 74, 0.15)",
                              color: "#f6b84a",
                              border: "1px solid rgba(246, 184, 74, 0.35)",
                            }}
                          />
                        )}
                      </TableCell>

                      {/* Column 5: Case Access Scope */}
                      <TableCell>
                        <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap alignItems="center">
                          {u.role?.toLowerCase() === "admin" ? (
                            <Chip
                              size="small"
                              label="All Cases (Admin Oversight)"
                              sx={{
                                height: 18,
                                fontSize: 9,
                                fontWeight: 800,
                                bgcolor: "rgba(255, 101, 101, 0.1)",
                                color: "#ff6565",
                                border: "1px solid rgba(255, 101, 101, 0.25)",
                              }}
                            />
                          ) : (u.assigned_cases || []).length === 0 ? (
                            <Typography variant="caption" sx={{ color: "#52685e", fontSize: 10, fontStyle: "italic" }}>
                              Generic Shared Access
                            </Typography>
                          ) : (
                            (u.assigned_cases || []).map((cNum) => (
                              <Chip
                                key={cNum}
                                size="small"
                                label={cNum}
                                sx={{
                                  height: 18,
                                  fontSize: 8.5,
                                  fontWeight: 700,
                                  fontFamily: "JetBrains Mono",
                                  bgcolor: "#08140f",
                                  color: "#8fa89d",
                                  border: "1px solid rgba(61, 255, 174, 0.15)",
                                }}
                              />
                            ))
                          )}

                          {u.role?.toLowerCase() !== "admin" && (
                            <Button
                              size="small"
                              disabled={isBusy}
                              onClick={() => handleOpenCaseEditor(u)}
                              startIcon={<EditIcon sx={{ fontSize: 11 }} />}
                              sx={{
                                fontSize: 9.5,
                                py: 0,
                                px: 0.6,
                                minWidth: "auto",
                                color: "#3dffae",
                                textTransform: "none",
                                "&:hover": { bgcolor: "rgba(61, 255, 174, 0.08)" },
                              }}
                            >
                              Scope
                            </Button>
                          )}
                        </Stack>
                      </TableCell>

                      {/* Column 6: Administrative Actions */}
                      <TableCell align="right">
                        <Stack direction="row" spacing={0.8} justifyContent="flex-end" alignItems="center">
                          {isPending ? (
                            <Button
                              size="small"
                              variant="contained"
                              disabled={isBusy}
                              onClick={() => handleApproveUser(u)}
                              startIcon={actionInProgress[u.id] === "activating" ? <CircularProgress size={12} sx={{ color: "#020806" }} /> : <VerifiedUserIcon sx={{ fontSize: 13 }} />}
                              sx={{
                                py: 0.3,
                                px: 1.2,
                                fontSize: 10.5,
                                fontWeight: 800,
                                bgcolor: "#3dffae",
                                color: "#020806",
                                textTransform: "none",
                                "&:hover": { bgcolor: "#6dffc7" },
                              }}
                            >
                              {actionInProgress[u.id] === "activating" ? "Approving..." : "Approve & Activate"}
                            </Button>
                          ) : (
                            <Button
                              size="small"
                              variant="outlined"
                              disabled={isBusy || isSelf}
                              onClick={() => setConfirmDeactivateUser(u)}
                              startIcon={actionInProgress[u.id] === "deactivating" ? <CircularProgress size={12} sx={{ color: "#ff6565" }} /> : <BlockIcon sx={{ fontSize: 13 }} />}
                              sx={{
                                py: 0.2,
                                px: 1,
                                fontSize: 10,
                                fontWeight: 700,
                                borderColor: "rgba(255, 101, 101, 0.3)",
                                color: "#ff6565",
                                textTransform: "none",
                                "&:hover": { borderColor: "#ff6565", bgcolor: "rgba(255, 101, 101, 0.1)" },
                                "&.Mui-disabled": { opacity: 0.4 },
                              }}
                            >
                              {isSelf ? "Self Protected" : actionInProgress[u.id] === "deactivating" ? "Deactivating..." : "Deactivate"}
                            </Button>
                          )}
                        </Stack>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </TableContainer>

        {/* Informational Guidance Footer */}
        <Box
          sx={{
            mt: 2,
            p: 1.5,
            bgcolor: "#08140f",
            borderRadius: "8px",
            border: "1px solid rgba(61, 255, 174, 0.08)",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 1,
          }}
        >
          <Stack direction="row" spacing={1} alignItems="center">
            <SecurityIcon sx={{ color: "#3dffae", fontSize: 16 }} />
            <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
              <b>Security Boundary Notice:</b> Self-deactivation and self-demotion are blocked by server-side safeguards. Deactivating an account immediately revokes all associated backend sessions.
            </Typography>
          </Stack>

          <Typography variant="caption" sx={{ color: "#52685e", fontSize: 10.5 }}>
            DFIS v2.0 • Administrator RBAC Engine
          </Typography>
        </Box>
      </DialogContent>

      {/* Modal Actions */}
      <DialogActions sx={{ bgcolor: "#08140f", borderTop: "1px solid rgba(61, 255, 174, 0.1)", p: 1.5 }}>
        <Button onClick={onClose} variant="contained" sx={{ bgcolor: "#3dffae", color: "#020806", fontWeight: 800, fontSize: 11.5 }}>
          Done
        </Button>
      </DialogActions>

      {/* SUB-DIALOG 1: Case Access Scope Assignment Editor */}
      {editingCaseUser && (
        <Dialog open={Boolean(editingCaseUser)} onClose={() => !isSavingCases && setEditingCaseUser(null)} maxWidth="xs" fullWidth>
          <DialogTitle sx={{ bgcolor: "#08140f", color: "#3dffae", fontWeight: 800, fontSize: 14.5, borderBottom: "1px solid rgba(61, 255, 174, 0.12)" }}>
            <Stack direction="row" spacing={1} alignItems="center">
              <FolderSharedIcon sx={{ color: "#3dffae", fontSize: 18 }} />
              <span>Assign Case Access Scope</span>
            </Stack>
          </DialogTitle>

          <DialogContent sx={{ bgcolor: "#050f0b", pt: 2 }}>
            <Typography variant="body2" sx={{ color: "#eefaf4", fontSize: 12, mb: 0.5, fontWeight: 700 }}>
              Practitioner: {editingCaseUser.full_name || editingCaseUser.username} (@{editingCaseUser.username})
            </Typography>
            <Typography variant="caption" sx={{ color: "#8fa89d", display: "block", mb: 2, fontSize: 11 }}>
              Select specific investigations this practitioner is authorized to access. Unselected cases remain restricted.
            </Typography>

            <Stack spacing={1} sx={{ maxHeight: 260, overflowY: "auto", pr: 0.5 }}>
              {caseOptions.map((cNum) => {
                const isSelected = selectedCases.includes(cNum);
                return (
                  <Paper
                    key={cNum}
                    role="button"
                    tabIndex={0}
                    onClick={() => {
                      setSelectedCases((prev) =>
                        prev.includes(cNum) ? prev.filter((x) => x !== cNum) : [...prev, cNum]
                      );
                    }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedCases((prev) =>
                          prev.includes(cNum) ? prev.filter((x) => x !== cNum) : [...prev, cNum]
                        );
                      }
                    }}
                    sx={{
                      p: 1.2,
                      cursor: "pointer",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      bgcolor: isSelected ? "rgba(61, 255, 174, 0.12)" : "#08140f",
                      border: `1px solid ${isSelected ? "#3dffae" : "rgba(61, 255, 174, 0.12)"}`,
                      borderRadius: "8px",
                      transition: "all 0.15s ease",
                      "&:hover": { borderColor: "#3dffae" },
                      "&:focus-visible": { outline: "2px solid #3dffae" },
                    }}
                  >
                    <Typography sx={{ fontFamily: "JetBrains Mono", fontSize: 12, fontWeight: 700, color: isSelected ? "#3dffae" : "#eefaf4" }}>
                      {cNum}
                    </Typography>
                    <Chip
                      size="small"
                      label={isSelected ? "AUTHORIZED" : "RESTRICTED"}
                      sx={{
                        height: 18,
                        fontSize: 8.5,
                        fontWeight: 800,
                        fontFamily: "JetBrains Mono",
                        bgcolor: isSelected ? "#3dffae" : "#0d1e16",
                        color: isSelected ? "#020806" : "#52685e",
                      }}
                    />
                  </Paper>
                );
              })}
            </Stack>
          </DialogContent>

          <DialogActions sx={{ bgcolor: "#08140f", p: 1.5, borderTop: "1px solid rgba(61, 255, 174, 0.1)" }}>
            <Button onClick={() => setEditingCaseUser(null)} disabled={isSavingCases} sx={{ color: "#8fa89d", fontSize: 11 }}>
              Cancel
            </Button>
            <Button
              onClick={handleSaveCases}
              variant="contained"
              disabled={isSavingCases}
              startIcon={isSavingCases ? <CircularProgress size={14} sx={{ color: "#020806" }} /> : null}
              sx={{ bgcolor: "#3dffae", color: "#020806", fontWeight: 800, fontSize: 11 }}
            >
              {isSavingCases ? "Saving..." : "Save Scope Rules"}
            </Button>
          </DialogActions>
        </Dialog>
      )}

      {/* SUB-DIALOG 2: Deactivation Destructive Confirmation Dialog */}
      {confirmDeactivateUser && (
        <Dialog open={Boolean(confirmDeactivateUser)} onClose={() => setConfirmDeactivateUser(null)} maxWidth="xs" fullWidth>
          <DialogTitle sx={{ bgcolor: "#08140f", color: "#ff6565", p: 2, borderBottom: "1px solid rgba(255, 101, 101, 0.2)" }}>
            <Stack direction="row" spacing={1} alignItems="center">
              <WarningAmberIcon sx={{ color: "#ff6565", fontSize: 20 }} />
              <Typography variant="subtitle1" sx={{ fontWeight: 800, color: "#ff6565" }}>
                Confirm Account Deactivation
              </Typography>
            </Stack>
          </DialogTitle>

          <DialogContent sx={{ bgcolor: "#050f0b", p: 2.5 }}>
            <Typography variant="body2" sx={{ color: "#eefaf4", mb: 1.5, fontSize: 12.5 }}>
              Are you sure you want to deactivate practitioner account <b>@{confirmDeactivateUser.username}</b> ({confirmDeactivateUser.full_name || confirmDeactivateUser.username})?
            </Typography>
            <Alert severity="warning" sx={{ bgcolor: "rgba(255, 101, 101, 0.1)", color: "#ff8585", border: "1px solid rgba(255, 101, 101, 0.3)", fontSize: 11 }}>
              Deactivating this account will immediately revoke all active sessions for this practitioner. They will be unable to log in until re-activated.
            </Alert>
          </DialogContent>

          <DialogActions sx={{ bgcolor: "#08140f", p: 1.5, borderTop: "1px solid rgba(255, 101, 101, 0.15)" }}>
            <Button onClick={() => setConfirmDeactivateUser(null)} sx={{ color: "#8fa89d", fontSize: 11 }}>
              Cancel
            </Button>
            <Button
              onClick={handleConfirmDeactivate}
              variant="contained"
              sx={{ bgcolor: "#ff6565", color: "#020806", fontWeight: 800, fontSize: 11, "&:hover": { bgcolor: "#ff8585" } }}
            >
              Confirm Deactivation
            </Button>
          </DialogActions>
        </Dialog>
      )}
    </Dialog>
  );
}
