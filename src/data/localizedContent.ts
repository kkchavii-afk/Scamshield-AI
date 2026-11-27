import type { LanguageCode, SafetyTip } from '../types/scam';
import { DAILY_SAFETY_TIPS, PATTERN_PLAYBOOK } from './samplesAndTips';

const SAMPLE_TITLES: Record<LanguageCode, Record<string, string>> = {
  en: {},
  hi: {
    'msg-bank-otp': 'बैंक अलर्ट + OTP मांग',
    'msg-prize-lottery': 'नकली इनाम व शुल्क प्रस्ताव',
    'msg-parcel-apk': 'डिलीवरी + अज्ञात ऐप इंस्टॉल',
    'msg-promo-spam': 'थोक प्रचार स्पैम',
    'msg-safe-dentist': 'सामान्य अपॉइंटमेंट रिमाइंडर',
    'url-lookalike-bank': 'नकली बैंकिंग पोर्टल',
    'url-subdomain-spoof': 'सबडोमेन ब्रांड स्पूफिंग',
    'url-ip-port': 'IP पता और असामान्य पोर्ट',
    'url-official-gov': 'आधिकारिक सरकारी पोर्टल',
    'phone-irs-scam': 'टैक्स / गिरफ्तारी धमकी कॉल',
    'phone-intl-wangiri': 'अज्ञात अंतर्राष्ट्रीय मिस्ड कॉल',
    'phone-bank-spoof': 'कार्ड PIN / OTP पूछने वाला कॉलर',
  },
  es: {
    'msg-bank-otp': 'Alerta Bancaria + Solicitud OTP',
    'msg-prize-lottery': 'Premio Falso y Tarifa',
    'msg-parcel-apk': 'Entrega + Instalar App Desconocida',
    'msg-promo-spam': 'Spam Promocional Masivo',
    'msg-safe-dentist': 'Recordatorio de Cita Normal',
    'url-lookalike-bank': 'Portal Bancario Falso',
    'url-subdomain-spoof': 'Suplantación por Subdominio',
    'url-ip-port': 'Dirección IP y Puerto Inusual',
    'url-official-gov': 'Portal Público Oficial',
    'phone-irs-scam': 'Llamada de Amenaza Fiscal',
    'phone-intl-wangiri': 'Llamada Perdida Internacional',
    'phone-bank-spoof': 'Llamada Pidiendo PIN / OTP',
  },
  fr: {
    'msg-bank-otp': 'Alerte Bancaire + Demande OTP',
    'msg-prize-lottery': 'Faux Prix & Frais',
    'msg-parcel-apk': 'Colis + Application Inconnue',
    'msg-promo-spam': 'Spam Promotionnel',
    'msg-safe-dentist': 'Rappel de Rendez-vous Normal',
    'url-lookalike-bank': 'Faux Portail Bancaire',
    'url-subdomain-spoof': 'Usurpation par Sous-domaine',
    'url-ip-port': 'Adresse IP & Port Inhabituel',
    'url-official-gov': 'Portail Public Officiel',
    'phone-irs-scam': 'Appel de Menace Fiscale',
    'phone-intl-wangiri': 'Appel Manqué International',
    'phone-bank-spoof': 'Appel Demandant PIN / OTP',
  },
  ar: {
    'msg-bank-otp': 'تنبيه بنكي + طلب OTP',
    'msg-prize-lottery': 'جائزة مزيفة ورسوم',
    'msg-parcel-apk': 'توصيل + تثبيت تطبيق مجهول',
    'msg-promo-spam': 'رسائل دعائية مزعجة',
    'msg-safe-dentist': 'تذكير موعد عادي',
    'url-lookalike-bank': 'موقع بنكي مقلد',
    'url-subdomain-spoof': 'انتحال النطاق الفرعي',
    'url-ip-port': 'عنوان IP ومنفذ غير معتاد',
    'url-official-gov': 'بوابة حكومية رسمية',
    'phone-irs-scam': 'مكالمة تهديد ضريبي',
    'phone-intl-wangiri': 'مكالمة دولية فائتة مشبوهة',
    'phone-bank-spoof': 'متصل يطلب الرمز السري أو OTP',
  },
  pt: {
    'msg-bank-otp': 'Alerta Bancário + Pedido OTP',
    'msg-prize-lottery': 'Prêmio Falso e Taxa',
    'msg-parcel-apk': 'Entrega + Instalar App Desconhecido',
    'msg-promo-spam': 'Spam Promocional em Massa',
    'msg-safe-dentist': 'Lembrete de Consulta Normal',
    'url-lookalike-bank': 'Portal Bancário Falso',
    'url-subdomain-spoof': 'Falsificação de Subdomínio',
    'url-ip-port': 'Endereço IP e Porta Incomum',
    'url-official-gov': 'Portal Público Oficial',
    'phone-irs-scam': 'Chamada de Ameaça Fiscal',
    'phone-intl-wangiri': 'Chamada Perdida Internacional',
    'phone-bank-spoof': 'Chamada Pedindo PIN / OTP',
  },
  bn: {
    'msg-bank-otp': 'ব্যাংক সতর্কতা + OTP অনুরোধ',
    'msg-prize-lottery': 'ভুয়া পুরস্কার ও ফি',
    'msg-parcel-apk': 'ডেলিভারি + অজানা অ্যাপ ইনস্টল',
    'msg-promo-spam': 'প্রচারমূলক স্প্যাম',
    'msg-safe-dentist': 'সাধারণ অ্যাপয়েন্টমেন্ট রিমাইন্ডার',
    'url-lookalike-bank': 'নকল ব্যাংকিং পোর্টাল',
    'url-subdomain-spoof': 'সাবডোমেইন ছদ্মবেশ',
    'url-ip-port': 'IP ঠিকানা ও অস্বাভাবিক পোর্ট',
    'url-official-gov': 'অফিসিয়াল সরকারি পোর্টাল',
    'phone-irs-scam': 'ট্যাক্স / গ্রেপ্তারের হুমকি কল',
    'phone-intl-wangiri': 'অজানা আন্তর্জাতিক মিসড কল',
    'phone-bank-spoof': 'PIN / OTP চাওয়া কল',
  },
  ta: {
    'msg-bank-otp': 'வங்கி எச்சரிக்கை + OTP கோரிக்கை',
    'msg-prize-lottery': 'போலி பரிசு & கட்டணம்',
    'msg-parcel-apk': 'டெலிவரி + அறியப்படாத செயலி',
    'msg-promo-spam': 'விளம்பர ஸ்பேம்',
    'msg-safe-dentist': 'சாதாரண மருத்துவ நினைவூட்டல்',
    'url-lookalike-bank': 'போலி வங்கி இணையதளம்',
    'url-subdomain-spoof': 'துணை டொமைன் ஏமாற்று',
    'url-ip-port': 'IP முகவரி & அசாதாரண போர்ட்',
    'url-official-gov': 'அதிகாரப்பூர்வ அரசு தளம்',
    'phone-irs-scam': 'வரி / கைது மிரட்டல் அழைப்பு',
    'phone-intl-wangiri': 'அறியப்படாத சர்வதேச மிஸ்டு கால்',
    'phone-bank-spoof': 'PIN / OTP கேட்கும் அழைப்பு',
  },
  de: {
    'msg-bank-otp': 'Bank-Warnung + OTP-Anfrage',
    'msg-prize-lottery': 'Gefälschter Gewinn & Gebühr',
    'msg-parcel-apk': 'Paket + Unbekannte App',
    'msg-promo-spam': 'Massen-Werbespam',
    'msg-safe-dentist': 'Normaler Terminhinweis',
    'url-lookalike-bank': 'Gefälschtes Bankportal',
    'url-subdomain-spoof': 'Subdomain-Täuschung',
    'url-ip-port': 'IP-Adresse & Ungewöhnlicher Port',
    'url-official-gov': 'Offizielles Behördenportal',
    'phone-irs-scam': 'Steuer- / Haftbefehl-Anruf',
    'phone-intl-wangiri': 'Unbekannter Auslandsanruf',
    'phone-bank-spoof': 'Anrufer fragt nach PIN / OTP',
  },
  zh: {
    'msg-bank-otp': '银行警报 + 索要验证码',
    'msg-prize-lottery': '虚假中奖与手续费',
    'msg-parcel-apk': '快递 + 安装未知应用',
    'msg-promo-spam': '群发促销垃圾信息',
    'msg-safe-dentist': '正常预约提醒',
    'url-lookalike-bank': '仿冒银行网站',
    'url-subdomain-spoof': '子域名品牌仿冒',
    'url-ip-port': 'IP 地址与异常端口',
    'url-official-gov': '官方政务网站',
    'phone-irs-scam': '税务/逮捕威胁电话',
    'phone-intl-wangiri': '陌生国际未接来电',
    'phone-bank-spoof': '索要银行卡密码/验证码来电',
  },
};

export function getLocalizedSampleTitle(id: string, fallback: string, lang: LanguageCode): string {
  return SAMPLE_TITLES[lang]?.[id] || fallback;
}

const LOCALIZED_TIPS_SUMMARY: Partial<
  Record<LanguageCode, { title: string; rule: string }>
> = {
  hi: {
    title: 'अपना OTP या पासवर्ड कभी साझा न करें',
    rule: 'असली बैंक कभी कॉल या SMS पर आपका 6-अंकीय OTP नहीं मांगते।',
  },
  es: {
    title: 'Nunca compartas códigos OTP ni contraseñas',
    rule: 'Los bancos legítimos jamás piden tu código de verificación por llamada o SMS.',
  },
  fr: {
    title: 'Ne partagez jamais vos codes OTP',
    rule: 'Une vraie banque ne vous demandera jamais votre code de vérification par téléphone ou SMS.',
  },
  ar: {
    title: 'لا تشارك رمز التحقق OTP مع أي شخص',
    rule: 'البنوك الحقيقية لن تطلب منك أبداً قراءة رمز التحقق عبر الهاتف أو الرسائل.',
  },
  pt: {
    title: 'Nunca compartilhe códigos OTP ou senhas',
    rule: 'Bancos legítimos jamais pedem seu código de verificação por ligação ou SMS.',
  },
  bn: {
    title: 'কখনোই OTP বা পাসওয়ার্ড শেয়ার করবেন না',
    rule: 'আসল ব্যাংক কখনোই কল বা SMS-এ আপনার ৬-সংখ্যার OTP চায় না।',
  },
  ta: {
    title: 'OTP அல்லது கடவுச்சொல்லை ஒருபோதும் பகிராதீர்கள்',
    rule: 'உண்மையான வங்கிகள் அழைப்பு அல்லது SMS மூலம் உங்கள் OTP-ஐ கேட்காது.',
  },
  de: {
    title: 'Teilen Sie niemals Einmalcodes (OTP)',
    rule: 'Seriöse Banken fragen niemals telefonisch oder per SMS nach Ihrem Bestätigungscode.',
  },
  zh: {
    title: '切勿向任何人透露一次性验证码 (OTP)',
    rule: '正规银行绝不会通过电话或短信向您索要 6 位验证码。',
  },
};

export function getLocalizedTip(tip: SafetyTip, lang: LanguageCode): SafetyTip {
  if (lang === 'en') return tip;
  const localized = LOCALIZED_TIPS_SUMMARY[lang];
  if (!localized) return tip;
  if (tip.id === 'tip-otp') {
    return { ...tip, title: localized.title, actionableRule: localized.rule };
  }
  return tip;
}

export function getLocalizedSidebarTip(tip: SafetyTip, lang: LanguageCode): SafetyTip {
  if (lang === 'en') return tip;
  const localized = LOCALIZED_TIPS_SUMMARY[lang];
  if (!localized) return tip;
  return {
    ...tip,
    title: localized.title,
    actionableRule: localized.rule,
  };
}

export const SAFETY_TIPS_LIST = DAILY_SAFETY_TIPS;
export const SAFETY_PLAYBOOK_LIST = PATTERN_PLAYBOOK;
