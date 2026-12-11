import type { CipherSuiteId } from '@/lib/protocol/schemas';

const AVATAR_COLORS = ['#2563EB', '#059669', '#D97706', '#7C3AED', '#0891B2'] as const;

export function getAvatarStyle(username: string): { initials: string; backgroundColor: string } {
  const clean = username.trim().toUpperCase();
  const initials = clean.slice(0, 2) || 'NG';
  let hash = 0;
  for (let i = 0; i < clean.length; i += 1) {
    hash = (hash * 31 + clean.charCodeAt(i)) >>> 0;
  }
  return {
    initials,
    backgroundColor: AVATAR_COLORS[hash % AVATAR_COLORS.length],
  };
}

export function getCurveDisplayLabel(suite: CipherSuiteId): 'Curve25519' | 'NIST P-256' {
  return suite === 'ECC-25519-CHACHA-v1' ? 'Curve25519' : 'NIST P-256';
}

export function formatShortTime(isoTimestamp: string): string {
  try {
    const d = new Date(isoTimestamp);
    return d.toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit', hour12: false });
  } catch {
    return '';
  }
}

export function mapErrorCodeToNaturalVietnamese(code?: string): string {
  switch (code) {
    case 'USERNAME_TAKEN':
      return 'Tên đăng nhập này đã có người sử dụng.';
    case 'INVALID_CREDENTIALS':
      return 'Tên đăng nhập hoặc mật khẩu chưa đúng.';
    case 'RATE_LIMITED':
      return 'Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút.';
    case 'VALIDATION_ERROR':
      return 'Tên đăng nhập chỉ dùng chữ thường, số hoặc dấu gạch dưới và mật khẩu tối thiểu 8 ký tự.';
    case 'NOT_FOUND':
      return 'Không tìm thấy tài khoản người nhận.';
    case 'UNAUTHORIZED':
      return 'Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.';
    default:
      return 'Không thể thực hiện yêu cầu lúc này. Vui lòng thử lại.';
  }
}
