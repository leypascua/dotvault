import type {
  ApiErrorPayload,
  CompleteOnboardingRequest,
  CompleteOnboardingResponse,
  OnboardingStatusResponse,
  TestClientCredentialsRequest,
  TestClientCredentialsResponse,
  TestDatabaseRequest,
  TestDatabaseResponse,
  TestOAuthRequest,
  TestOAuthResponse,
} from './types';

export class OnboardingApiError extends Error {
  readonly payload: ApiErrorPayload;

  constructor(payload: ApiErrorPayload) {
    super(payload.detail || payload.title);
    this.payload = payload;
  }
}

export function resolveAppBasePath(pathname: string = window.location.pathname): string {
  return pathname.replace(/\/onboarding(?:\/.*)?$/i, '').replace(/\/+$/, '');
}

export class OnboardingApiClient {
  private readonly basePath: string;
  private setupToken = '';

  constructor(basePath: string = resolveAppBasePath()) {
    this.basePath = basePath.replace(/\/+$/, '');
  }

  setSetupToken(token: string): void {
    this.setupToken = token.trim();
  }

  clearSetupToken(): void {
    this.setupToken = '';
  }

  hasSetupToken(): boolean {
    return this.setupToken.length > 0;
  }

  async getStatus(): Promise<OnboardingStatusResponse> {
    return this.request<OnboardingStatusResponse>(`${this.basePath}/api/onboarding/status`, { method: 'GET' }, false);
  }

  async verifyToken(token: string): Promise<void> {
    this.setSetupToken(token);
    try {
      await this.request<{ valid: boolean }>(`${this.basePath}/api/onboarding/verify-token`, { method: 'POST' }, true);
    } catch (err) {
      this.clearSetupToken();
      throw err;
    }
  }

  async testDatabase(req: TestDatabaseRequest): Promise<TestDatabaseResponse> {
    return this.request<TestDatabaseResponse>(
      `${this.basePath}/api/onboarding/test-database`,
      { method: 'POST', body: JSON.stringify(req) },
      true
    );
  }

  async testOAuth(req: TestOAuthRequest): Promise<TestOAuthResponse> {
    return this.request<TestOAuthResponse>(
      `${this.basePath}/api/onboarding/test-oauth`,
      { method: 'POST', body: JSON.stringify(req) },
      true
    );
  }

  async testClientCredentials(req: TestClientCredentialsRequest): Promise<TestClientCredentialsResponse> {
    return this.request<TestClientCredentialsResponse>(
      `${this.basePath}/api/onboarding/test-client-credentials`,
      { method: 'POST', body: JSON.stringify(req) },
      true
    );
  }

  async complete(req: CompleteOnboardingRequest): Promise<CompleteOnboardingResponse> {
    return this.request<CompleteOnboardingResponse>(
      `${this.basePath}/api/onboarding/complete`,
      { method: 'POST', body: JSON.stringify(req) },
      true
    );
  }

  async checkHealth(): Promise<string | null> {
    try {
      const response = await fetch(`${this.basePath}/health`, { cache: 'no-store' });
      if (!response.ok) return null;
      const body = (await response.json()) as { status?: string };
      return body.status ?? null;
    } catch {
      return null;
    }
  }

  private async request<T>(url: string, init: RequestInit, withToken: boolean): Promise<T> {
    const headers = new Headers(init.headers);
    headers.set('Accept', 'application/json');
    if (init.body) headers.set('Content-Type', 'application/json');
    if (withToken && this.setupToken) headers.set('X-DotVault-Setup-Token', this.setupToken);

    const response = await fetch(url, { ...init, headers, cache: 'no-store' });
    if (!response.ok) {
      throw new OnboardingApiError(await this.parseError(response));
    }

    return (await response.json()) as T;
  }

  private async parseError(response: Response): Promise<ApiErrorPayload> {
    const retryAfter = response.headers.get('Retry-After');
    const retryAfterSeconds = retryAfter ? Number.parseInt(retryAfter, 10) : undefined;
    try {
      const json = (await response.json()) as Record<string, unknown>;
      return {
        status: response.status,
        title: typeof json.title === 'string' ? json.title : response.statusText,
        detail: typeof json.detail === 'string' ? json.detail : `Request failed with HTTP ${response.status}.`,
        errorCode: typeof json.errorCode === 'string' ? json.errorCode : 'HttpError',
        retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
      };
    } catch {
      return {
        status: response.status,
        title: response.statusText || 'Error',
        detail: `Request failed with HTTP ${response.status}.`,
        errorCode: 'HttpError',
        retryAfterSeconds: Number.isFinite(retryAfterSeconds) ? retryAfterSeconds : undefined,
      };
    }
  }
}
