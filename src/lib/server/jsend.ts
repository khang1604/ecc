import { NextResponse } from 'next/server';

const NO_STORE_HEADERS = {
  'Cache-Control': 'no-store, no-cache, must-revalidate',
};

export function jsendSuccess<T>(data: T, message = 'OK', status = 200): NextResponse {
  return NextResponse.json(
    {
      success: true,
      data,
      message,
    },
    { status, headers: NO_STORE_HEADERS },
  );
}

export function jsendError(
  code: string,
  message: string,
  status: number,
  details: unknown = null,
): NextResponse {
  return NextResponse.json(
    {
      success: false,
      error: {
        code,
        message,
        details,
      },
    },
    { status, headers: NO_STORE_HEADERS },
  );
}
