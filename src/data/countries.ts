export interface CountryDialOption {
  iso: string;
  name: string;
  dialCode: string;
}

export const COUNTRY_DIAL_OPTIONS: CountryDialOption[] = [
  { iso: 'IN', name: 'India', dialCode: '+91' },
  { iso: 'US', name: 'United States / Canada', dialCode: '+1' },
  { iso: 'GB', name: 'United Kingdom', dialCode: '+44' },
  { iso: 'AE', name: 'United Arab Emirates', dialCode: '+971' },
  { iso: 'AU', name: 'Australia', dialCode: '+61' },
  { iso: 'SG', name: 'Singapore', dialCode: '+65' },
  { iso: 'DE', name: 'Germany', dialCode: '+49' },
  { iso: 'FR', name: 'France', dialCode: '+33' },
  { iso: 'ES', name: 'Spain', dialCode: '+34' },
  { iso: 'BR', name: 'Brazil', dialCode: '+55' },
  { iso: 'SA', name: 'Saudi Arabia', dialCode: '+966' },
  { iso: 'BD', name: 'Bangladesh', dialCode: '+880' },
  { iso: 'PK', name: 'Pakistan', dialCode: '+92' },
  { iso: 'LK', name: 'Sri Lanka', dialCode: '+94' },
  { iso: 'NP', name: 'Nepal', dialCode: '+977' },
  { iso: 'JP', name: 'Japan', dialCode: '+81' },
  { iso: 'CN', name: 'China', dialCode: '+86' },
  { iso: 'KR', name: 'South Korea', dialCode: '+82' },
  { iso: 'PH', name: 'Philippines', dialCode: '+63' },
  { iso: 'ID', name: 'Indonesia', dialCode: '+62' },
  { iso: 'MY', name: 'Malaysia', dialCode: '+60' },
  { iso: 'NG', name: 'Nigeria', dialCode: '+234' },
  { iso: 'ZA', name: 'South Africa', dialCode: '+27' },
  { iso: 'KE', name: 'Kenya', dialCode: '+254' },
  { iso: 'EG', name: 'Egypt', dialCode: '+20' },
  { iso: 'MX', name: 'Mexico', dialCode: '+52' },
  { iso: 'IT', name: 'Italy', dialCode: '+39' },
  { iso: 'NL', name: 'Netherlands', dialCode: '+31' },
  { iso: 'PT', name: 'Portugal', dialCode: '+351' },
  { iso: 'CUSTOM', name: 'Other / Enter + Code Manually', dialCode: '' },
];
