export function isValidImei(value) {
  const digits = String(value || '').trim();
  if (!/^\\d{15}$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let digit = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

export function isValidDeviceIdentifier(value) {
  const identifier = String(value || '').trim();
  if (!/^[A-Za-z0-9._:-]{6,32}$/.test(identifier)) return false;

  // A 16-character Android ID is hexadecimal and may contain only digits.
  if (/^\\d+$/.test(identifier)) {
    if (identifier.length === 16) return true;
    return isValidImei(identifier);
  }
  return true;
}
