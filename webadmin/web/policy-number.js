// Convert Java's ASCII decimal spellings to an HTML number value without
// rounding through JavaScript's Number. Other spellings stay editable as text.
export function numberInputValue(raw) {
    if (raw === '') return '';
    // Java String.trim() strips U+0000 through U+0020 at each end.
    const match = /^[\x00-\x20]*([+-]?)([0-9]+)[\x00-\x20]*$/.exec(raw);
    if (!match) return null;
    const digits = match[2].replace(/^0+(?=[0-9])/, '');
    // A Java long has at most 19 digits. Longer text may also overflow an HTML number.
    if (digits.length > 19) return null;
    return match[1] === '-' ? '-' + digits : digits;
}
