import type { ProblemDetails } from './types';

/** Typed error thrown for every non-2xx API response (RFC 9457 problem+json). */
export class ApiProblem extends Error implements ProblemDetails {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail?: string;
  readonly code?: string;

  constructor(problem: ProblemDetails) {
    super(problem.detail ? `${problem.title}: ${problem.detail}` : problem.title);
    this.name = 'ApiProblem';
    this.type = problem.type;
    this.title = problem.title;
    this.status = problem.status;
    this.detail = problem.detail;
    this.code = problem.code;
  }
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined;
}

/**
 * Builds an ApiProblem from a response status and body text.
 * Tolerates non-JSON / non-problem bodies (e.g. proxy errors while the
 * backend is down) by synthesising a generic problem.
 */
export function parseProblem(status: number, statusText: string, bodyText: string): ApiProblem {
  let body: unknown = null;
  if (bodyText) {
    try {
      body = JSON.parse(bodyText);
    } catch {
      body = null;
    }
  }
  if (body !== null && typeof body === 'object') {
    const o = body as Record<string, unknown>;
    return new ApiProblem({
      type: str(o.type) ?? 'about:blank',
      title: str(o.title) ?? (statusText || `HTTP ${status}`),
      status: typeof o.status === 'number' ? o.status : status,
      detail: str(o.detail),
      code: str(o.code),
    });
  }
  return new ApiProblem({
    type: 'about:blank',
    title: statusText || `HTTP ${status}`,
    status,
    detail: bodyText ? bodyText.slice(0, 500) : undefined,
  });
}

/** Problem used when fetch itself fails (backend unreachable, network error). */
export function networkProblem(err: unknown): ApiProblem {
  return new ApiProblem({
    type: 'about:blank',
    title: 'Backend unreachable',
    status: 0,
    detail: err instanceof Error ? err.message : String(err),
    code: 'network-error',
  });
}
