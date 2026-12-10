import React, { useState, useEffect } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogContent,
  DialogTitle,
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
import CloseIcon from "@mui/icons-material/Close";
import { useAuth } from "./AuthContext.jsx";

export default function LoginModal({ open, onClose }) {
  const { isDemoMode, presetUsers, login, currentUser } = useAuth();
  const [selectedPreset, setSelectedPreset] = useState(currentUser || (isDemoMode && presetUsers?.length > 0 ? presetUsers[0] : null));
  const [username, setUsername] = useState(currentUser?.username || (isDemoMode && selectedPreset?.username ? selectedPreset.username : ""));
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [usernameError, setUsernameError] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (isDemoMode && presetUsers && presetUsers.length > 0 && !selectedPreset) {
      const initial = presetUsers[0];
      setSelectedPreset(initial);
      setUsername((prev) => prev || initial.username);
    }
  }, [isDemoMode, presetUsers, selectedPreset]);

  const handleSelectPreset = (user) => {
    setSelectedPreset(user);
    setUsername(user.username || user.email);
    setPassword("");
    setErrorMessage("");
    setUsernameError("");
    setPasswordError("");
  };

  const validateForm = () => {
    let isValid = true;
    const cleanUser = username.trim();

    if (!cleanUser) {
      setUsernameError("Username or email is required.");
      isValid = false;
    } else {
      setUsernameError("");
    }

    if (!password) {
      setPasswordError("Password is required.");
      isValid = false;
    } else {
      setPasswordError("");
    }

    return isValid;
  };

  const handleLoginSubmit = async (e) => {
    e?.preventDefault();
    setErrorMessage("");

    if (!validateForm()) {
      return;
    }

    setIsSubmitting(true);
    try {
      const result = await login(username.trim(), password);
      if (result.success) {
        setPassword("");
        setUsernameError("");
        setPasswordError("");
        if (onClose) onClose();
      } else {
        setErrorMessage(result.error || "Invalid username or password.");
      }
    } catch {
      setErrorMessage("Authentication failed. Please check credentials and try again.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={isSubmitting ? undefined : onClose}
      maxWidth="xs"
      fullWidth
      PaperProps={{
        sx: {
          bgcolor: "#08140f",
          border: "1px solid rgba(61, 255, 174, 0.22)",
          borderRadius: "14px",
          boxShadow: "0 25px 80px rgba(0,0,0,0.8), 0 0 30px rgba(61, 255, 174, 0.08)",
        },
      }}
    >
      <DialogTitle sx={{ bgcolor: "#08140f", color: "#3dffae", p: 2.5, pb: 1.5, borderBottom: "1px solid rgba(61, 255, 174, 0.12)" }}>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Stack direction="row" spacing={1.2} alignItems="center">
            <Box
              sx={{
                width: 32,
                height: 32,
                borderRadius: "8px",
                bgcolor: "rgba(61, 255, 174, 0.1)",
                border: "1px solid rgba(61, 255, 174, 0.3)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
              }}
            >
              <FingerprintIcon sx={{ color: "#3dffae", fontSize: 20 }} />
            </Box>
            <Box>
              <Typography variant="h6" component="h2" sx={{ fontWeight: 800, fontSize: 16, color: "#eefaf4", lineHeight: 1.2 }}>
                DFIS Access Control
              </Typography>
              <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10 }}>
                Forensic Role-Based Authentication
              </Typography>
            </Box>
          </Stack>

          {onClose && (
            <IconButton
              size="small"
              onClick={onClose}
              disabled={isSubmitting}
              aria-label="Close authentication modal"
              sx={{ color: "#52685e", "&:hover": { color: "#eefaf4" } }}
            >
              <CloseIcon sx={{ fontSize: 18 }} />
            </IconButton>
          )}
        </Stack>
      </DialogTitle>

      <DialogContent sx={{ bgcolor: "#050f0b", p: 2.5, pt: 2 }}>
        {/* Quick Persona Selector — Rendered ONLY when demo_mode is true */}
        {isDemoMode && presetUsers && presetUsers.length > 0 && (
          <>
            <Typography
              variant="caption"
              id="modal-persona-selector-label"
              sx={{ color: "#52685e", fontWeight: 800, textTransform: "uppercase", fontSize: 9.5, display: "block", mb: 1 }}
            >
              EVALUATION PERSONAS (DEMO MODE)
            </Typography>

            <Box
              role="group"
              aria-labelledby="modal-persona-selector-label"
              sx={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 1, mb: 2 }}
            >
              {presetUsers.map((user) => {
                const isSelected = selectedPreset?.id === user.id;
                return (
                  <Paper
                    key={user.id}
                    role="button"
                    tabIndex={isSubmitting ? -1 : 0}
                    aria-pressed={isSelected}
                    onClick={() => !isSubmitting && handleSelectPreset(user)}
                    onKeyDown={(e) => {
                      if (!isSubmitting && (e.key === "Enter" || e.key === " ")) {
                        e.preventDefault();
                        handleSelectPreset(user);
                      }
                    }}
                    sx={{
                      p: 1.2,
                      cursor: isSubmitting ? "not-allowed" : "pointer",
                      bgcolor: isSelected ? "rgba(61, 255, 174, 0.1)" : "#08140f",
                      border: `1px solid ${isSelected ? "#3dffae" : "rgba(61, 255, 174, 0.12)"}`,
                      borderRadius: "8px",
                      transition: "all 0.15s ease",
                      opacity: isSubmitting ? 0.7 : 1,
                      "&:hover": { borderColor: isSubmitting ? undefined : "#3dffae" },
                      "&:focus-visible": { outline: "2px solid #3dffae" },
                    }}
                  >
                    <Stack direction="row" justifyContent="space-between" alignItems="center">
                      <Typography variant="subtitle2" sx={{ color: isSelected ? "#3dffae" : "#eefaf4", fontWeight: 800, fontSize: 12 }}>
                        {user.name}
                      </Typography>
                      <Chip
                        size="small"
                        label={user.role}
                        sx={{
                          height: 16,
                          fontSize: 8.5,
                          fontWeight: 800,
                          fontFamily: "JetBrains Mono",
                          bgcolor: isSelected ? "#3dffae" : "#0d1e16",
                          color: isSelected ? "#020806" : "#8fa89d",
                        }}
                      />
                    </Stack>
                    <Typography variant="caption" sx={{ color: "#8fa89d", fontSize: 10, display: "block", mt: 0.3 }}>
                      {user.badge}
                    </Typography>
                  </Paper>
                );
              })}
            </Box>
          </>
        )}

        {/* Error Alert */}
        {errorMessage && (
          <Alert
            severity="error"
            role="alert"
            sx={{
              mb: 2,
              bgcolor: "rgba(255, 101, 101, 0.12)",
              color: "#ff8585",
              border: "1px solid rgba(255, 101, 101, 0.3)",
              fontSize: 11.5,
              "& .MuiAlert-icon": { color: "#ff6565" },
            }}
          >
            {errorMessage}
          </Alert>
        )}

        {/* Credentials Form */}
        <Box
          component="form"
          onSubmit={handleLoginSubmit}
          noValidate
          aria-busy={isSubmitting}
          sx={{ display: "flex", flexDirection: "column", gap: 1.6 }}
        >
          <TextField
            fullWidth
            size="small"
            id="modal-signin-username"
            name="username"
            label="USERNAME OR EMAIL"
            autoComplete="username"
            required
            value={username}
            disabled={isSubmitting}
            error={Boolean(usernameError)}
            helperText={usernameError}
            onChange={(e) => {
              setUsername(e.target.value);
              if (usernameError) setUsernameError("");
              if (errorMessage) setErrorMessage("");
            }}
            onBlur={() => {
              if (!username.trim()) setUsernameError("Username or email is required.");
            }}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SecurityIcon sx={{ color: usernameError ? "#ff6565" : "#52685e", fontSize: 16 }} />
                </InputAdornment>
              ),
            }}
            sx={{
              bgcolor: "#08140f",
              borderRadius: "8px",
              "& .MuiOutlinedInput-root": {
                fontSize: 12.5,
                fontFamily: "JetBrains Mono",
                "& fieldset": { borderColor: usernameError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                "&:hover fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
                "&.Mui-focused fieldset": { borderColor: usernameError ? "#ff6565" : "#3dffae" },
              },
              "& .MuiFormHelperText-root": {
                color: "#ff8585",
                fontSize: 10,
                mt: 0.3,
              },
            }}
          />

          <TextField
            fullWidth
            size="small"
            id="modal-signin-password"
            name="password"
            type={showPassword ? "text" : "password"}
            label="PASSWORD"
            autoComplete="current-password"
            required
            value={password}
            disabled={isSubmitting}
            placeholder="Enter password..."
            error={Boolean(passwordError)}
            helperText={passwordError}
            onChange={(e) => {
              setPassword(e.target.value);
              if (passwordError) setPasswordError("");
              if (errorMessage) setErrorMessage("");
            }}
            onBlur={() => {
              if (!password) setPasswordError("Password is required.");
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
              bgcolor: "#08140f",
              borderRadius: "8px",
              "& .MuiOutlinedInput-root": {
                fontSize: 12.5,
                fontFamily: "JetBrains Mono",
                "& fieldset": { borderColor: passwordError ? "#ff6565" : "rgba(61, 255, 174, 0.15)" },
                "&:hover fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
                "&.Mui-focused fieldset": { borderColor: passwordError ? "#ff6565" : "#3dffae" },
              },
              "& .MuiFormHelperText-root": {
                color: "#ff8585",
                fontSize: 10,
                mt: 0.3,
              },
            }}
          />

          <Button
            type="submit"
            fullWidth
            variant="contained"
            disabled={isSubmitting}
            sx={{
              mt: 0.5,
              py: 1.1,
              bgcolor: "#3dffae",
              color: "#020806",
              fontWeight: 800,
              fontSize: 12.5,
              borderRadius: "8px",
              boxShadow: "0 0 15px rgba(61, 255, 174, 0.25)",
              transition: "all 0.15s ease",
              "&:hover": { bgcolor: "#6dffc7" },
              "&:focus-visible": { outline: "2px solid #3dffae" },
              "&.Mui-disabled": { bgcolor: "rgba(61, 255, 174, 0.2)", color: "#52685e" },
            }}
          >
            {isSubmitting ? (
              <Stack direction="row" spacing={1} alignItems="center">
                <CircularProgress size={15} sx={{ color: "#020806" }} />
                <span>Authenticating...</span>
              </Stack>
            ) : (
              "Sign In"
            )}
          </Button>
        </Box>
      </DialogContent>
    </Dialog>
  );
}
