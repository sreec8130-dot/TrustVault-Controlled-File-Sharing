import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  apiRequest,
  setCsrfToken,
  type AuthResponse,
  type User,
} from "../lib/api";

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<User>;
  register: (name: string, email: string, password: string) => Promise<User>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  applyAuthResponse: (res: AuthResponse) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  // Prevents stale initial /auth/me responses (e.g., during cold starts) from overwriting newer login/register/logout state.
  const authEpochRef = useRef(0);

  const applyAuthResponse = useCallback((res: AuthResponse) => {
    authEpochRef.current += 1;
    setCsrfToken(res.csrfToken);
    setUser(res.user);
  }, []);

  const refreshSession = useCallback(async () => {
    const requestEpoch = authEpochRef.current;
    try {
      const res = await apiRequest<AuthResponse>("/auth/me");
      if (requestEpoch === authEpochRef.current) {
        setCsrfToken(res.csrfToken);
        setUser(res.user);
      }
    } catch {
      if (requestEpoch === authEpochRef.current) {
        setCsrfToken(null);
        setUser(null);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const login = useCallback(
    async (email: string, password: string) => {
      const res = await apiRequest<AuthResponse>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      applyAuthResponse(res);
      setLoading(false);
      return res.user;
    },
    [applyAuthResponse]
  );

  const register = useCallback(
    async (name: string, email: string, password: string) => {
      const res = await apiRequest<AuthResponse>("/auth/register", {
        method: "POST",
        body: JSON.stringify({ name, email, password }),
      });
      applyAuthResponse(res);
      setLoading(false);
      return res.user;
    },
    [applyAuthResponse]
  );

  const logout = useCallback(async () => {
    authEpochRef.current += 1;
    try {
      await apiRequest<{ ok: boolean }>("/auth/logout", {
        method: "POST",
      });
    } finally {
      setCsrfToken(null);
      setUser(null);
      setLoading(false);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        register,
        logout,
        refreshSession,
        applyAuthResponse,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
