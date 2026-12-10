import React, { useState, useEffect, useRef } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  InputAdornment,
  Paper,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import FingerprintIcon from "@mui/icons-material/Fingerprint";
import LockIcon from "@mui/icons-material/Lock";
import VisibilityIcon from "@mui/icons-material/Visibility";
import VisibilityOffIcon from "@mui/icons-material/VisibilityOff";
import SecurityIcon from "@mui/icons-material/Security";
import ArrowBackIcon from "@mui/icons-material/ArrowBack";
import PersonOutlineIcon from "@mui/icons-material/PersonOutline";
import EmailOutlinedIcon from "@mui/icons-material/EmailOutlined";
import VerifiedUserIcon from "@mui/icons-material/VerifiedUser";
import CheckCircleOutlineIcon from "@mui/icons-material/CheckCircleOutline";
import AdminPanelSettingsIcon from "@mui/icons-material/AdminPanelSettings";
import TerminalIcon from "@mui/icons-material/Terminal";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";
import { useAuth } from "./AuthContext.jsx";

export default function SignUpView({ onNavigate }) {
  const { authConfig, refreshAuthConfig } = useAuth();
  const isRegistrationEnabled = Boolean(authConfig?.registration_enabled);

  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [fullNameError, setFullNameError] = useState("");
  const [usernameError, setUsernameError] = useState("");
  const [emailError, setEmailError] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [confirmPasswordError, setConfirmPasswordError] = useState("");

  const [errorMessage, setErrorMessage] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isSubmitted, setIsSubmitted] = useState(false);

  const successHeadingRef = useRef(null);
  const errorAlertRef = useRef(null);
  const returnButtonRef = useRef(null);

  // Security Invariant: Wipe sensitive password values when unmounting / navigating away
  useEffect(() => {
    return () => {
      setPassword("");
      setConfirmPassword("");
    };
  }, []);

  // Accessibility Invariant: Focus management upon successful registration or error
  useEffect(() => {
    if (isSubmitted && returnButtonRef.current) {
      returnButtonRef.current.focus();
    }
  }, [isSubmitted]);

  useEffect(() => {
    if (errorMessage && errorAlertRef.current) {
      errorAlertRef.current.focus();
    }
  }, [errorMessage]);

  const validateForm = () => {
    let isValid = true;

    // Full name validation
    const cleanName = fullName.trim();
    if (!cleanName) {
      setFullNameError("Full name is required.");
      isValid = false;
    } else if (cleanName.length > 255) {
      setFullNameError("Full name cannot exceed 255 characters.");
      isValid = false;
    } else {
      setFullNameError("");
    }

    // Username validation (3-64 chars, alphanumeric + safe chars)
    const cleanUsername = username.trim();
    if (!cleanUsername) {
      setUsernameError("Username is required.");
      isValid = false;
    } else if (cleanUsername.length < 3 || cleanUsername.length > 64) {
      setUsernameError("Username must be between 3 and 64 characters.");
      isValid = false;
    } else if (!/^[a-zA-Z0-9_.-]+$/.test(cleanUsername)) {
      setUsernameError("Username contains invalid characters. Use alphanumeric, dot, hyphen, or underscore.");
      isValid = false;
    } else {
      setUsernameError("");
    }

    // Email validation
    const cleanEmail = email.trim().toLowerCase();
    if (!cleanEmail) {
      setEmailError("Official email address is required.");
      isValid = false;
    } else if (cleanEmail.length > 255) {
      setEmailError("Email cannot exceed 255 characters.");
      isValid = false;
    } else if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(cleanEmail)) {
      setEmailError("Please enter a valid email address.");
      isValid = false;
    } else {
      setEmailError("");
    }

    // Password validation (12-128 chars)
    if (!password) {
      setPasswordError("Password is required.");
      isValid = false;
    } else if (password.length < 12) {
      setPasswordError("Password must be at least 12 characters.");
      isValid = false;
    } else if (password.length > 128) {
      setPasswordError("Password cannot exceed 128 characters.");
      isValid = false;
    } else {
      setPasswordError("");
    }

    // Confirm password validation
    if (!confirmPassword) {
      setConfirmPasswordError("Please confirm your password.");
      isValid = false;
    } else if (password !== confirmPassword) {
      setConfirmPasswordError("Passwords do not match.");
      isValid = false;
    } else {
      setConfirmPasswordError("");
    }

    return isValid;
  };

  const handleRegisterSubmit = async (e) => {
    e?.preventDefault();
    setErrorMessage("");

    if (!validateForm()) {
      return;
    }

    setIsSubmitting(true);
    try {
      const response = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          full_name: fullName.trim(),
          username: username.trim(),
          email: email.trim().toLowerCase(),
          password: password,
          password_confirm: confirmPassword,
        }),
      });

      if (response.status === 202) {
        // HTTP 202 Accepted: Registration request submitted and pending approval
        setPassword("");
        setConfirmPassword("");
        setIsSubmitted(true);
        return;
      }

      if (response.status === 403) {
        let detail = "Public registration is disabled in the current environment.";
        try {
          const errData = await response.json();
          if (errData?.detail) detail = errData.detail;
        } catch {}
        setErrorMessage(detail);
        if (typeof refreshAuthConfig === "function") {
          refreshAuthConfig();
        }
        return;
      }

      if (response.status === 422) {
        let detail = "Validation failed. Please verify that all fields meet security constraints.";
        try {
          const errData = await response.json();
          if (errData?.detail) {
            if (Array.isArray(errData.detail)) {
              detail = errData.detail.map((d) => d.msg || d.message || JSON.stringify(d)).join(". ");
            } else {
              detail = String(errData.detail);
            }
          }
        } catch {}
        setErrorMessage(detail);
        return;
      }

      let errorDetail = "An error occurred while processing the registration request. Please try again.";
      try {
        const errData = await response.json();
        if (errData?.detail) errorDetail = String(errData.detail);
      } catch {}
      setErrorMessage(errorDetail);
    } catch {
      setErrorMessage("Registration service unreachable. Please verify network connection and try again.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Box
      sx={{
        minHeight: "100vh",
        bgcolor: "#020807",
        color: "#eefaf4",
        display: "flex",
        flexDirection: "column",
        position: "relative",
        overflow: "hidden",
      }}
    >
      {/* Background ambient lighting */}
      <Box sx={{ position: "absolute", top: "15%", right: "10%", width: 400, height: 400, borderRadius: "50%", bgcolor: "rgba(61, 255, 174, 0.04)", filter: "blur(100px)", pointerEvents: "none" }} />
      <Box sx={{ position: "absolute", bottom: "10%", left: "10%", width: 400, height: 400, borderRadius: "50%", bgcolor: "rgba(0, 200, 140, 0.03)", filter: "blur(100px)", pointerEvents: "none" }} />

      {/* Top Header */}
      <Box
        component="header"
        sx={{
          p: { xs: "12px 20px", sm: "18px 36px" },
          borderBottom: "1px solid rgba(61, 255, 174, 0.14)",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          bgcolor: "rgba(2, 8, 7, 0.8)",
          backdropFilter: "blur(12px)",
        }}
      >
        <Button
          onClick={() => onNavigate("landing")}
          startIcon={<ArrowBackIcon sx={{ fontSize: 16 }} />}
          sx={{
            color: "#8fa89d",
            fontSize: 12.5,
            fontWeight: 700,
            textTransform: "none",
            "&:hover": { color: "#3dffae" },
            "&:focus-visible": { outline: "2px solid #3dffae" },
          }}
        >
          Return to DFIS Home
        </Button>

        <Stack direction="row" spacing={1} alignItems="center">
          <Box
            sx={{
              width: 28,
              height: 28,
              borderRadius: "6px",
              bgcolor: "rgba(61, 255, 174, 0.1)",
              border: "1px solid rgba(61, 255, 174, 0.3)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
            }}
          >
            <FingerprintIcon sx={{ color: "#3dffae", fontSize: 17 }} />
          </Box>
          <Typography variant="h6" sx={{ fontWeight: 800, fontSize: 15, color: "#eefaf4" }}>
            DFIS
          </Typography>
        </Stack>
      </Box>

      {/* Main Container */}
      <Box
        component="main"
        sx={{
          flex: 1,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          p: { xs: 2, sm: 3.5 },
          zIndex: 2,
        }}
      >
        <Paper
          elevation={0}
          sx={{
            width: "100%",
            maxWidth: isRegistrationEnabled && !isSubmitted ? 560 : 540,
            p: { xs: 2.5, sm: 3.5 },
            bgcolor: "#08140f",
            border: "1px solid rgba(61, 255, 174, 0.22)",
            borderRadius: "16px",
            boxShadow: "0 25px 80px rgba(0,0,0,0.6), 0 0 40px rgba(61, 255, 174, 0.06)",
          }}
        >
          {/* MODE 1: SUCCESS CONFIRMATION STATE */}
          {isSubmitted ? (
            <Box
              role="status"
              aria-live="polite"
              sx={{ textAlign: "center", py: 1.5 }}
            >
              <Box
                sx={{
                  width: 56,
                  height: 56,
                  mx: "auto",
                  mb: 2,
                  borderRadius: "50%",
                  bgcolor: "rgba(61, 255, 174, 0.12)",
                  border: "1px solid rgba(61, 255, 174, 0.4)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  boxShadow: "0 0 30px rgba(61, 255, 174, 0.25)",
                }}
              >
                <CheckCircleOutlineIcon sx={{ color: "#3dffae", fontSize: 32 }} />
              </Box>

              <Typography
                ref={successHeadingRef}
                tabIndex={-1}
                variant="h5"
                component="h1"
                sx={{ fontWeight: 800, color: "#eefaf4", letterSpacing: "-0.02em", mb: 1, outline: "none" }}
              >
                Registration request submitted
              </Typography>

              <Typography variant="body1" sx={{ color: "#3dffae", fontSize: 13.5, fontWeight: 600, mb: 2 }}>
                Your account is pending administrator approval. You will be able to sign in after an administrator activates your account.
              </Typography>

              <Alert
                severity="info"
                icon={<VerifiedUserIcon sx={{ color: "#3dffae" }} />}
                sx={{
                  mb: 3,
                  textAlign: "left",
                  bgcolor: "rgba(61, 255, 174, 0.08)",
                  color: "#eefaf4",
                  border: "1px solid rgba(61, 255, 174, 0.25)",
                  fontSize: 12,
                  lineHeight: 1.5,
                }}
              >
                In compliance with forensic chain of custody standards (ISO/IEC 27037 & NIST SP 800-86), all self-registered accounts are initially provisioned as inactive <code>VIEWER</code> accounts. An administrator must verify and activate your credentials before sign-in is permitted.
              </Alert>

              <Button
                ref={returnButtonRef}
                fullWidth
                variant="contained"
                onClick={() => onNavigate("signin")}
                startIcon={<LockIcon sx={{ fontSize: 16 }} />}
                sx={{
                  py: 1.2,
                  bgcolor: "#3dffae",
                  color: "#020806",
                  fontWeight: 800,
                  fontSize: 13,
                  borderRadius: "8px",
                  boxShadow: "0 0 20px rgba(61, 255, 174, 0.3)",
                  transition: "all 0.15s ease",
                  "&:hover": { bgcolor: "#6dffc7", boxShadow: "0 0 30px rgba(61, 255, 174, 0.5)" },
                  "&:focus-visible": { outline: "2px solid #3dffae" },
                }}
              >
                Return to Sign In
              </Button>
            </Box>
          ) : !isRegistrationEnabled ? (
            /* MODE 2: REGISTRATION DISABLED (INFORMATIONAL PROVISIONING VIEW) */
            <Box>
              <Box sx={{ textAlign: "center", mb: 2.5 }}>
                <Box
                  sx={{
                    width: 44,
                    height: 44,
                    mx: "auto",
                    mb: 1.5,
                    borderRadius: "12px",
                    bgcolor: "rgba(61, 255, 174, 0.1)",
                    border: "1px solid rgba(61, 255, 174, 0.35)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    boxShadow: "0 0 20px rgba(61, 255, 174, 0.2)",
                  }}
                >
                  <AdminPanelSettingsIcon sx={{ color: "#3dffae", fontSize: 24 }} />
                </Box>
                <Typography variant="h5" component="h1" sx={{ fontWeight: 800, color: "#eefaf4", letterSpacing: "-0.02em" }}>
                  Practitioner Account Provisioning
                </Typography>
                <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 12.5, mt: 0.4 }}>
                  Digital Forensics Access Governance & Security
                </Typography>
              </Box>

              <Alert
                severity="info"
                icon={<VerifiedUserIcon sx={{ color: "#3dffae" }} />}
                sx={{
                  mb: 2.5,
                  bgcolor: "rgba(61, 255, 174, 0.08)",
                  color: "#eefaf4",
                  border: "1px solid rgba(61, 255, 174, 0.25)",
                  fontSize: 12,
                  lineHeight: 1.5,
                }}
              >
                In compliance with forensic chain of custody standards (ISO/IEC 27037 & NIST SP 800-86), open public self-registration is disabled in this environment. DFIS accounts must be provisioned and authorized by a laboratory system administrator.
              </Alert>

              {/* Role Hierarchy Overview */}
              <Paper
                sx={{
                  p: 2,
                  mb: 2,
                  bgcolor: "#050f0b",
                  border: "1px solid rgba(61, 255, 174, 0.12)",
                  borderRadius: "8px",
                }}
              >
                <Typography variant="subtitle2" sx={{ color: "#3dffae", fontWeight: 800, fontSize: 12, mb: 1, display: "flex", alignItems: "center", gap: 0.8 }}>
                  <SecurityIcon sx={{ fontSize: 16 }} />
                  Laboratory Role Hierarchy (RBAC)
                </Typography>
                <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 11.5, mb: 1.5, lineHeight: 1.4 }}>
                  Each account is assigned strict capability boundaries to maintain audit isolation:
                </Typography>
                <Stack spacing={0.8}>
                  <Stack direction="row" spacing={1} alignItems="center">
                    <Chip size="small" label="ADMIN" sx={{ bgcolor: "#0d1e16", color: "#3dffae", fontSize: 9.5, fontFamily: "JetBrains Mono", fontWeight: 800, minWidth: 80 }} />
                    <Typography variant="caption" sx={{ color: "#eefaf4", fontSize: 11 }}>
                      Full laboratory management, rule deployment, and case access
                    </Typography>
                  </Stack>
                  <Stack direction="row" spacing={1} alignItems="center">
                    <Chip size="small" label="EXAMINER" sx={{ bgcolor: "#0d1e16", color: "#3dffae", fontSize: 9.5, fontFamily: "JetBrains Mono", fontWeight: 800, minWidth: 80 }} />
                    <Typography variant="caption" sx={{ color: "#eefaf4", fontSize: 11 }}>
                      Evidence acquisition, ingestion, case analysis, and report generation
                    </Typography>
                  </Stack>
                  <Stack direction="row" spacing={1} alignItems="center">
                    <Chip size="small" label="ANALYST" sx={{ bgcolor: "#0d1e16", color: "#8fa89d", fontSize: 9.5, fontFamily: "JetBrains Mono", fontWeight: 800, minWidth: 80 }} />
                    <Typography variant="caption" sx={{ color: "#eefaf4", fontSize: 11 }}>
                      Timeline review, Sigma/YARA execution, and artifact inspection
                    </Typography>
                  </Stack>
                  <Stack direction="row" spacing={1} alignItems="center">
                    <Chip size="small" label="VIEWER" sx={{ bgcolor: "#0d1e16", color: "#8fa89d", fontSize: 9.5, fontFamily: "JetBrains Mono", fontWeight: 800, minWidth: 80 }} />
                    <Typography variant="caption" sx={{ color: "#eefaf4", fontSize: 11 }}>
                      Read-only audit review and report viewing (mutations blocked)
                    </Typography>
                  </Stack>
                </Stack>
              </Paper>

              {/* Admin CLI Provisioning Reference */}
              <Paper
                sx={{
                  p: 2,
                  mb: 2.5,
                  bgcolor: "#050f0b",
                  border: "1px solid rgba(61, 255, 174, 0.12)",
                  borderRadius: "8px",
                }}
              >
                <Typography variant="subtitle2" sx={{ color: "#3dffae", fontWeight: 800, fontSize: 12, mb: 0.8, display: "flex", alignItems: "center", gap: 0.8 }}>
                  <TerminalIcon sx={{ fontSize: 16 }} />
                  Administrator CLI Provisioning Command
                </Typography>
                <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 11, mb: 1 }}>
                  System administrators provision new practitioner credentials on the server via:
                </Typography>
                <Box
                  component="code"
                  sx={{
                    display: "block",
                    p: 1.2,
                    bgcolor: "#020806",
                    border: "1px solid rgba(61, 255, 174, 0.2)",
                    borderRadius: "6px",
                    color: "#3dffae",
                    fontSize: 10.5,
                    fontFamily: "JetBrains Mono, monospace",
                    wordBreak: "break-all",
                  }}
                >
                  python -m app.services.auth_provision --username &lt;user&gt; --role examiner --email &lt;email&gt;
                </Box>
              </Paper>

              <Button
                fullWidth
                variant="contained"
                onClick={() => onNavigate("signin")}
                startIcon={<LockIcon sx={{ fontSize: 16 }} />}
                sx={{
                  py: 1.2,
                  bgcolor: "#3dffae",
                  color: "#020806",
                  fontWeight: 800,
                  fontSize: 13,
                  borderRadius: "8px",
                  boxShadow: "0 0 20px rgba(61, 255, 174, 0.3)",
                  transition: "all 0.15s ease",
                  "&:hover": { bgcolor: "#6dffc7", boxShadow: "0 0 30px rgba(61, 255, 174, 0.5)" },
                  "&:focus-visible": { outline: "2px solid #3dffae" },
                }}
              >
                Go to Practitioner Sign In
              </Button>
            </Box>
          ) : (
            /* MODE 3: INTERACTIVE SELF-REGISTRATION FORM */
            <Box>
              <Box sx={{ textAlign: "center", mb: 2 }}>
                <Box
                  sx={{
                    width: 44,
                    height: 44,
                    mx: "auto",
                    mb: 1.2,
                    borderRadius: "12px",
                    bgcolor: "rgba(61, 255, 174, 0.1)",
                    border: "1px solid rgba(61, 255, 174, 0.35)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "center",
                    boxShadow: "0 0 20px rgba(61, 255, 174, 0.2)",
                  }}
                >
                  <PersonOutlineIcon sx={{ color: "#3dffae", fontSize: 24 }} />
                </Box>
                <Typography variant="h5" component="h1" sx={{ fontWeight: 800, color: "#eefaf4", letterSpacing: "-0.02em" }}>
                  Practitioner Registration
                </Typography>
                <Typography variant="body2" sx={{ color: "#8fa89d", fontSize: 12, mt: 0.3 }}>
                  Self-registration creates an inactive VIEWER account pending approval
                </Typography>
              </Box>

              {errorMessage && (
                <Alert
                  ref={errorAlertRef}
                  tabIndex={-1}
                  severity="error"
                  role="alert"
                  aria-live="assertive"
                  sx={{
                    mb: 2,
                    bgcolor: "rgba(255, 101, 101, 0.12)",
                    color: "#ff8585",
                    border: "1px solid rgba(255, 101, 101, 0.3)",
                    fontSize: 12,
                    outline: "none",
                    "& .MuiAlert-icon": { color: "#ff6565" },
                  }}
                >
                  {errorMessage}
                </Alert>
              )}

              <Box
                component="form"
                onSubmit={handleRegisterSubmit}
                noValidate
                aria-busy={isSubmitting}
                sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}
              >
                {/* Full Name */}
                <TextField
                  fullWidth
                  size="small"
                  id="register-fullname"
                  name="full_name"
                  label="FULL NAME"
                  autoComplete="name"
                  required
                  value={fullName}
                  disabled={isSubmitting}
                  placeholder="e.g. Elena Rostova"
                  error={Boolean(fullNameError)}
                  helperText={fullNameError}
                  FormHelperTextProps={{ id: "register-fullname-helper" }}
                  inputProps={{
                    "aria-invalid": Boolean(fullNameError),
                    "aria-describedby": fullNameError ? "register-fullname-helper" : undefined,
                  }}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    if (fullNameError) setFullNameError("");
                    if (errorMessage) setErrorMessage("");
                  }}
                  onBlur={() => {
                    if (!fullName.trim()) setFullNameError("Full name is required.");
                  }}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <PersonOutlineIcon sx={{ color: fullNameError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    bgcolor: "#050f0b",
                    borderRadius: "8px",
                    "& .MuiOutlinedInput-root": {
                      fontSize: 12.5,
                      fontFamily: "Inter, sans-serif",
                      "& fieldset": { borderColor: fullNameError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                      "&:hover fieldset": { borderColor: fullNameError ? "#ff6565" : "#3dffae" },
                      "&.Mui-focused fieldset": { borderColor: fullNameError ? "#ff6565" : "#3dffae" },
                    },
                    "& .MuiFormHelperText-root": {
                      color: "#ff8585",
                      fontSize: 10.5,
                      mt: 0.3,
                    },
                  }}
                />

                {/* Username */}
                <TextField
                  fullWidth
                  size="small"
                  id="register-username"
                  name="username"
                  label="DESIRED USERNAME"
                  autoComplete="username"
                  required
                  value={username}
                  disabled={isSubmitting}
                  placeholder="e.g. elena_r (3-64 characters)"
                  error={Boolean(usernameError)}
                  helperText={usernameError || "Alphanumeric, dot, hyphen, or underscore."}
                  FormHelperTextProps={{ id: "register-username-helper" }}
                  inputProps={{
                    "aria-invalid": Boolean(usernameError),
                    "aria-describedby": "register-username-helper",
                  }}
                  onChange={(e) => {
                    setUsername(e.target.value);
                    if (usernameError) setUsernameError("");
                    if (errorMessage) setErrorMessage("");
                  }}
                  onBlur={() => {
                    const clean = username.trim();
                    if (!clean) setUsernameError("Username is required.");
                    else if (clean.length < 3 || clean.length > 64) setUsernameError("Username must be between 3 and 64 characters.");
                    else if (!/^[a-zA-Z0-9_.-]+$/.test(clean)) setUsernameError("Invalid characters in username.");
                  }}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <SecurityIcon sx={{ color: usernameError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    bgcolor: "#050f0b",
                    borderRadius: "8px",
                    "& .MuiOutlinedInput-root": {
                      fontSize: 12.5,
                      fontFamily: "JetBrains Mono",
                      "& fieldset": { borderColor: usernameError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                      "&:hover fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
                      "&.Mui-focused fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
                    },
                    "& .MuiFormHelperText-root": {
                      color: usernameError ? "#ff8585" : "#8fa89d",
                      fontSize: 10.5,
                      mt: 0.3,
                    },
                  }}
                />

                {/* Email */}
                <TextField
                  fullWidth
                  size="small"
                  id="register-email"
                  name="email"
                  type="email"
                  label="OFFICIAL EMAIL ADDRESS"
                  autoComplete="email"
                  required
                  value={email}
                  disabled={isSubmitting}
                  placeholder="e.g. elena.rostova@dfis.local"
                  error={Boolean(emailError)}
                  helperText={emailError}
                  FormHelperTextProps={{ id: "register-email-helper" }}
                  inputProps={{
                    "aria-invalid": Boolean(emailError),
                    "aria-describedby": emailError ? "register-email-helper" : undefined,
                  }}
                  onChange={(e) => {
                    setEmail(e.target.value);
                    if (emailError) setEmailError("");
                    if (errorMessage) setErrorMessage("");
                  }}
                  onBlur={() => {
                    const clean = email.trim();
                    if (!clean) setEmailError("Official email address is required.");
                    else if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(clean)) setEmailError("Please enter a valid email address.");
                  }}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <EmailOutlinedIcon sx={{ color: emailError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    bgcolor: "#050f0b",
                    borderRadius: "8px",
                    "& .MuiOutlinedInput-root": {
                      fontSize: 12.5,
                      fontFamily: "JetBrains Mono",
                      "& fieldset": { borderColor: emailError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                      "&:hover fieldset": { borderColor: emailError ? "#ff6565" : "#3dffae" },
                      "&.Mui-focused fieldset": { borderColor: emailError ? "#ff6565" : "#3dffae" },
                    },
                    "& .MuiFormHelperText-root": {
                      color: "#ff8585",
                      fontSize: 10.5,
                      mt: 0.3,
                    },
                  }}
                />

                {/* Password */}
                <TextField
                  fullWidth
                  size="small"
                  id="register-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  label="PASSWORD (MIN 12 CHARACTERS)"
                  autoComplete="new-password"
                  required
                  value={password}
                  disabled={isSubmitting}
                  placeholder="Minimum 12 characters..."
                  error={Boolean(passwordError)}
                  helperText={passwordError || "Must be 12 to 128 characters in length."}
                  FormHelperTextProps={{ id: "register-password-helper" }}
                  inputProps={{
                    "aria-invalid": Boolean(passwordError),
                    "aria-describedby": "register-password-helper",
                  }}
                  onChange={(e) => {
                    setPassword(e.target.value);
                    if (passwordError) setPasswordError("");
                    if (confirmPassword && e.target.value !== confirmPassword) {
                      setConfirmPasswordError("Passwords do not match.");
                    } else if (confirmPassword && e.target.value === confirmPassword) {
                      setConfirmPasswordError("");
                    }
                    if (errorMessage) setErrorMessage("");
                  }}
                  onBlur={() => {
                    if (!password) setPasswordError("Password is required.");
                    else if (password.length < 12) setPasswordError("Password must be at least 12 characters.");
                    else if (password.length > 128) setPasswordError("Password cannot exceed 128 characters.");
                  }}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <LockIcon sx={{ color: passwordError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                      </InputAdornment>
                    ),
                    endAdornment: (
                      <InputAdornment position="end">
                        <IconButton
                          size="small"
                          aria-label={showPassword ? "Hide password" : "Show password"}
                          onClick={() => setShowPassword(!showPassword)}
                          disabled={isSubmitting}
                          sx={{ color: "#52685e", "&:hover": { color: "#3dffae" } }}
                        >
                          {showPassword ? <VisibilityOffIcon sx={{ fontSize: 16 }} /> : <VisibilityIcon sx={{ fontSize: 16 }} />}
                        </IconButton>
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    bgcolor: "#050f0b",
                    borderRadius: "8px",
                    "& .MuiOutlinedInput-root": {
                      fontSize: 12.5,
                      fontFamily: "JetBrains Mono",
                      "& fieldset": { borderColor: passwordError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                      "&:hover fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
                      "&.Mui-focused fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
                    },
                    "& .MuiFormHelperText-root": {
                      color: passwordError ? "#ff8585" : "#8fa89d",
                      fontSize: 10.5,
                      mt: 0.3,
                    },
                  }}
                />

                {/* Confirm Password */}
                <TextField
                  fullWidth
                  size="small"
                  id="register-password-confirm"
                  name="password_confirm"
                  type={showConfirmPassword ? "text" : "password"}
                  label="CONFIRM PASSWORD"
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  disabled={isSubmitting}
                  placeholder="Re-enter password..."
                  error={Boolean(confirmPasswordError)}
                  helperText={confirmPasswordError}
                  FormHelperTextProps={{ id: "register-password-confirm-helper" }}
                  inputProps={{
                    "aria-invalid": Boolean(confirmPasswordError),
                    "aria-describedby": confirmPasswordError ? "register-password-confirm-helper" : undefined,
                  }}
                  onChange={(e) => {
                    setConfirmPassword(e.target.value);
                    if (confirmPasswordError) setConfirmPasswordError("");
                    if (password && e.target.value !== password) {
                      setConfirmPasswordError("Passwords do not match.");
                    }
                    if (errorMessage) setErrorMessage("");
                  }}
                  onBlur={() => {
                    if (!confirmPassword) setConfirmPasswordError("Please confirm your password.");
                    else if (password !== confirmPassword) setConfirmPasswordError("Passwords do not match.");
                  }}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <LockIcon sx={{ color: confirmPasswordError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                      </InputAdornment>
                    ),
                    endAdornment: (
                      <InputAdornment position="end">
                        <IconButton
                          size="small"
                          aria-label={showConfirmPassword ? "Hide password confirmation" : "Show password confirmation"}
                          onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                          disabled={isSubmitting}
                          sx={{ color: "#52685e", "&:hover": { color: "#3dffae" } }}
                        >
                          {showConfirmPassword ? <VisibilityOffIcon sx={{ fontSize: 16 }} /> : <VisibilityIcon sx={{ fontSize: 16 }} />}
                        </IconButton>
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    bgcolor: "#050f0b",
                    borderRadius: "8px",
                    "& .MuiOutlinedInput-root": {
                      fontSize: 12.5,
                      fontFamily: "JetBrains Mono",
                      "& fieldset": { borderColor: confirmPasswordError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                      "&:hover fieldset": { borderColor: confirmPasswordError ? "#ff6565" : "#3dffae" },
                      "&.Mui-focused fieldset": { borderColor: confirmPasswordError ? "#ff6565" : "#3dffae" },
                    },
                    "& .MuiFormHelperText-root": {
                      color: "#ff8585",
                      fontSize: 10.5,
                      mt: 0.3,
                    },
                  }}
                />

                {/* Initial Role & Approval Governance Notice */}
                <Paper
                  sx={{
                    p: 1.5,
                    bgcolor: "#050f0b",
                    border: "1px solid rgba(61, 255, 174, 0.12)",
                    borderRadius: "8px",
                  }}
                >
                  <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 0.5 }}>
                    <Chip
                      size="small"
                      label="INITIAL ROLE: VIEWER"
                      sx={{
                        bgcolor: "#0d1e16",
                        color: "#f6b84a",
                        border: "1px solid rgba(246, 184, 74, 0.3)",
                        fontFamily: "JetBrains Mono",
                        fontSize: 9.5,
                        fontWeight: 800,
                      }}
                    />
                    <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 11 }}>
                      Status: <b>Inactive (Pending Approval)</b>
                    </Typography>
                  </Stack>
                  <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10.5, lineHeight: 1.4, display: "block" }}>
                    Self-registration submits an access request. To protect forensic integrity, your account will remain inactive until a system administrator reviews and activates your credentials.
                  </Typography>
                </Paper>

                {/* Submit Button */}
                <Button
                  type="submit"
                  fullWidth
                  variant="contained"
                  disabled={isSubmitting}
                  sx={{
                    mt: 0.5,
                    py: 1.2,
                    bgcolor: "#3dffae",
                    color: "#020806",
                    fontWeight: 800,
                    fontSize: 13,
                    borderRadius: "8px",
                    boxShadow: "0 0 20px rgba(61, 255, 174, 0.3)",
                    transition: "all 0.15s ease",
                    "&:hover": { bgcolor: "#6dffc7", boxShadow: "0 0 30px rgba(61, 255, 174, 0.5)" },
                    "&:focus-visible": { outline: "2px solid #3dffae" },
                    "&.Mui-disabled": { bgcolor: "rgba(61, 255, 174, 0.2)", color: "#52685e" },
                  }}
                >
                  {isSubmitting ? (
                    <Stack direction="row" spacing={1} alignItems="center">
                      <CircularProgress size={16} sx={{ color: "#020806" }} />
                      <span>Submitting Request...</span>
                    </Stack>
                  ) : (
                    "Submit Registration Request"
                  )}
                </Button>
              </Box>

              {/* Footer Switch to Sign In */}
              <Stack direction="row" justifyContent="center" alignItems="center" spacing={1} sx={{ mt: 2, fontSize: 12, color: "#8fa89d" }}>
                <InfoOutlinedIcon sx={{ fontSize: 14, color: "#52685e" }} />
                <span>Already have an account?</span>
                <button
                  type="button"
                  onClick={() => onNavigate("signin")}
                  style={{
                    background: "none",
                    border: "none",
                    color: "#3dffae",
                    fontWeight: 700,
                    cursor: "pointer",
                    padding: 0,
                    textDecoration: "underline",
                  }}
                >
                  Sign In to Workstation
                </button>
              </Stack>
            </Box>
          )}
        </Paper>
      </Box>
    </Box>
  );
}
