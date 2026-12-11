// PolicySchema.parseBoolean accepts these spellings in stored and pinned policies.
// Keep an invalid value distinguishable from either valid choice.
export function policyBoolean(value) {
    switch (String(value ?? '').trim().toLowerCase()) {
        case 'true': case 'yes': case 'on': case '1':
            return 'true';
        case 'false': case 'no': case 'off': case '0':
            return 'false';
        default:
            return '';
    }
}
