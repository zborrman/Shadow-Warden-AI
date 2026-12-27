'use client'
// Portal chrome in 11 languages (owner decision 2026-12-02, see docs/i18n-plan.md).
// English is the source and the key; a string with no entry reads in English, so a
// new label never shows blank. Covers the menu, breadcrumb, top bar and screen
// titles only - the bodies of the screens are still English. Machine-assisted
// drafts, no native-speaker review yet. The language is kept on this device.
import { Fragment, createElement, useCallback, useEffect, useState, type ReactNode } from 'react'
import { ROW_LANGS, type Rows } from './i18n/rows'
import { AUTH_ROWS } from './i18n/auth'
import { HEALTH_ROWS } from './i18n/health'
import { CATALOG_ROWS } from './i18n/catalog'
import { ASSISTANT_ROWS } from './i18n/assistant'
import { OVERVIEW_ROWS } from './i18n/overview'
import { KEYS_ROWS } from './i18n/keys'
import { SDK_ROWS } from './i18n/sdk'
import { SETTINGS_ROWS } from './i18n/settings'
import { STORE1_ROWS } from './i18n/store1'
import { STORE2_ROWS } from './i18n/store2'
import { STORE3_ROWS } from './i18n/store3'
import { PATENT_ROWS } from './i18n/patent'

export const UI_LANGS = [
  ['en', 'English'], ['fr', 'Français'], ['de', 'Deutsch'], ['es', 'Español'], ['it', 'Italiano'],
  ['pt', 'Português'], ['pl', 'Polski'], ['ru', 'Русский'], ['zh', '简体中文'], ['ja', '日本語'], ['ar', 'العربية'],
] as const
export type UiLang = (typeof UI_LANGS)[number][0]

const KEY = 'sw_ui_lang'
const EVENT = 'sw-ui-lang'

const L = (v: string[]) => v
const ORDER = [
  'Listing Preflight', 'Catalog Check', 'Account Health', 'Ask the Assistant', 'Overview', 'Develop',
  'API Keys', 'SDK & API', 'Account', 'Settings', 'Resources', 'Documentation', 'Pricing', 'Website',
  'New', 'Check a listing', 'Light theme', 'Dark theme', 'Switch colour theme', 'Switch theme',
  'Sign out', 'Close menu', 'Open menu', 'Workspace menu', 'Workspace', 'Docs', 'Status',
  'Packaging & Pallets', 'Cargo Documents',
  'Loading your workspace…', 'Language', 'Store', 'US Patents',
]
const COLS: Record<Exclude<UiLang, 'en'>, string[]> = {
  fr: L(['Pré-contrôle d’annonce', 'Contrôle du catalogue', 'Santé du compte', 'Demander à l’assistant', 'Vue d’ensemble', 'Développer',
    'Clés API', 'SDK et API', 'Compte', 'Paramètres', 'Ressources', 'Documentation', 'Tarifs', 'Site web',
    'Nouveau', 'Vérifier une annonce', 'Thème clair', 'Thème sombre', 'Changer de thème de couleur', 'Changer de thème',
    'Se déconnecter', 'Fermer le menu', 'Ouvrir le menu', 'Menu de l’espace de travail', 'Espace de travail', 'Docs', 'État',
    'Emballage et palettes', 'Documents de transport',
    'Chargement de votre espace de travail…', 'Langue', 'Boutique', 'Brevets US']),
  de: L(['Listing-Vorprüfung', 'Katalogprüfung', 'Kontostatus', 'Assistenten fragen', 'Übersicht', 'Entwickeln',
    'API-Schlüssel', 'SDK & API', 'Konto', 'Einstellungen', 'Ressourcen', 'Dokumentation', 'Preise', 'Website',
    'Neu', 'Listing prüfen', 'Helles Design', 'Dunkles Design', 'Farbdesign wechseln', 'Design wechseln',
    'Abmelden', 'Menü schließen', 'Menü öffnen', 'Arbeitsbereich-Menü', 'Arbeitsbereich', 'Doku', 'Status',
    'Verpackung und Paletten', 'Frachtdokumente',
    'Ihr Arbeitsbereich wird geladen …', 'Sprache', 'Shop', 'US-Patente']),
  es: L(['Revisión previa del anuncio', 'Revisión del catálogo', 'Salud de la cuenta', 'Preguntar al asistente', 'Resumen', 'Desarrollo',
    'Claves de API', 'SDK y API', 'Cuenta', 'Ajustes', 'Recursos', 'Documentación', 'Precios', 'Sitio web',
    'Nuevo', 'Revisar un anuncio', 'Tema claro', 'Tema oscuro', 'Cambiar el tema de color', 'Cambiar de tema',
    'Cerrar sesión', 'Cerrar el menú', 'Abrir el menú', 'Menú del espacio de trabajo', 'Espacio de trabajo', 'Docs', 'Estado',
    'Embalaje y palés', 'Documentos de carga',
    'Cargando tu espacio de trabajo…', 'Idioma', 'Tienda', 'Patentes de EE. UU.']),
  it: L(['Pre-controllo dell’inserzione', 'Controllo del catalogo', 'Stato dell’account', 'Chiedi all’assistente', 'Panoramica', 'Sviluppo',
    'Chiavi API', 'SDK e API', 'Account', 'Impostazioni', 'Risorse', 'Documentazione', 'Prezzi', 'Sito web',
    'Nuovo', 'Controlla un’inserzione', 'Tema chiaro', 'Tema scuro', 'Cambia il tema colore', 'Cambia tema',
    'Esci', 'Chiudi il menu', 'Apri il menu', 'Menu dell’area di lavoro', 'Area di lavoro', 'Documenti', 'Stato',
    'Imballaggi e pallet', 'Documenti di trasporto',
    'Caricamento dell’area di lavoro…', 'Lingua', 'Negozio', 'Brevetti USA']),
  pt: L(['Pré-verificação do anúncio', 'Verificação do catálogo', 'Saúde da conta', 'Perguntar ao assistente', 'Visão geral', 'Desenvolvimento',
    'Chaves de API', 'SDK e API', 'Conta', 'Configurações', 'Recursos', 'Documentação', 'Preços', 'Site',
    'Novo', 'Verificar um anúncio', 'Tema claro', 'Tema escuro', 'Alternar o tema de cores', 'Alternar tema',
    'Sair', 'Fechar o menu', 'Abrir o menu', 'Menu do espaço de trabalho', 'Espaço de trabalho', 'Docs', 'Status',
    'Embalagem e paletes', 'Documentos de carga',
    'Carregando seu espaço de trabalho…', 'Idioma', 'Loja', 'Patentes dos EUA']),
  pl: L(['Wstępna kontrola oferty', 'Kontrola katalogu', 'Kondycja konta', 'Zapytaj asystenta', 'Przegląd', 'Dla programistów',
    'Klucze API', 'SDK i API', 'Konto', 'Ustawienia', 'Zasoby', 'Dokumentacja', 'Cennik', 'Strona internetowa',
    'Nowość', 'Sprawdź ofertę', 'Jasny motyw', 'Ciemny motyw', 'Zmień motyw kolorystyczny', 'Zmień motyw',
    'Wyloguj się', 'Zamknij menu', 'Otwórz menu', 'Menu przestrzeni roboczej', 'Przestrzeń robocza', 'Dokumentacja', 'Status',
    'Opakowania i palety', 'Dokumenty przewozowe',
    'Wczytywanie przestrzeni roboczej…', 'Język', 'Sklep', 'Patenty USA']),
  ru: L(['Предпроверка листинга', 'Проверка каталога', 'Состояние аккаунта', 'Спросить ассистента', 'Обзор', 'Разработка',
    'API-ключи', 'SDK и API', 'Аккаунт', 'Настройки', 'Ресурсы', 'Документация', 'Цены', 'Сайт',
    'Новое', 'Проверить листинг', 'Светлая тема', 'Тёмная тема', 'Сменить цветовую тему', 'Сменить тему',
    'Выйти', 'Закрыть меню', 'Открыть меню', 'Меню рабочего пространства', 'Рабочее пространство', 'Документы', 'Статус',
    'Packaging & Pallets', 'Cargo Documents',
    'Загрузка рабочего пространства…', 'Язык', 'Магазин', 'Патенты США']),
  zh: L(['商品上架预检', '商品目录检查', '账户健康', '询问助手', '概览', '开发',
    'API 密钥', 'SDK 与 API', '账户', '设置', '资源', '文档', '价格', '网站',
    '新', '检查商品信息', '浅色主题', '深色主题', '切换颜色主题', '切换主题',
    '退出登录', '关闭菜单', '打开菜单', '工作区菜单', '工作区', '文档', '状态',
    '包装与托盘', '货运单证',
    '正在加载您的工作区…', '语言', '店铺', '美国专利']),
  ja: L(['出品前チェック', 'カタログチェック', 'アカウントの健全性', 'アシスタントに質問', '概要', '開発',
    'API キー', 'SDK と API', 'アカウント', '設定', 'リソース', 'ドキュメント', '料金', 'ウェブサイト',
    '新着', '出品情報をチェック', 'ライトテーマ', 'ダークテーマ', 'カラーテーマを切り替え', 'テーマを切り替え',
    'ログアウト', 'メニューを閉じる', 'メニューを開く', 'ワークスペースメニュー', 'ワークスペース', 'ドキュメント', 'ステータス',
    '梱包とパレット', '貨物書類',
    'ワークスペースを読み込んでいます…', '言語', 'ストア', '米国特許']),
  ar: L(['الفحص المسبق للإعلان', 'فحص الكتالوج', 'سلامة الحساب', 'اسأل المساعد', 'نظرة عامة', 'التطوير',
    'مفاتيح API', 'SDK وAPI', 'الحساب', 'الإعدادات', 'الموارد', 'التوثيق', 'الأسعار', 'الموقع الإلكتروني',
    'جديد', 'افحص إعلانًا', 'سمة فاتحة', 'سمة داكنة', 'تبديل سمة الألوان', 'تبديل السمة',
    'تسجيل الخروج', 'إغلاق القائمة', 'فتح القائمة', 'قائمة مساحة العمل', 'مساحة العمل', 'التوثيق', 'الحالة',
    'التغليف والمنصات', 'مستندات الشحن',
    'جارٍ تحميل مساحة عملك…', 'اللغة', 'المتجر', 'براءات الاختراع الأمريكية']),
}

const fromRows = (rows: Rows) => rows.map(([en, ...v]) =>
  [en, Object.fromEntries(ROW_LANGS.map((l, i) => [l, v[i]]))] as const)

// Screen catalogs (lib/i18n/*.ts) are rows; the chrome above is columns.
export const CATALOG: Record<string, Partial<Record<UiLang, string>>> = Object.fromEntries([
  ...ORDER.map((en, i) => [en, Object.fromEntries(
    (Object.keys(COLS) as Exclude<UiLang, 'en'>[]).map(l => [l, COLS[l][i]]))] as const),
  ...fromRows(AUTH_ROWS),
  ...fromRows(HEALTH_ROWS),
  ...fromRows(CATALOG_ROWS),
  ...fromRows(ASSISTANT_ROWS),
  ...fromRows(OVERVIEW_ROWS),
  ...fromRows(KEYS_ROWS),
  ...fromRows(SDK_ROWS),
  ...fromRows(SETTINGS_ROWS),
  ...fromRows(STORE1_ROWS),
  ...fromRows(STORE2_ROWS),
  ...fromRows(STORE3_ROWS),
  ...fromRows(PATENT_ROWS),
])

export function isLang(v: unknown): v is UiLang {
  return typeof v === 'string' && UI_LANGS.some(([c]) => c === v)
}
export function readLang(): UiLang {
  if (typeof window === 'undefined') return 'en'
  try { const v = localStorage.getItem(KEY); return isLang(v) ? v : 'en' } catch { return 'en' }
}
export function translate(lang: UiLang, en: string): string {
  return (lang !== 'en' && CATALOG[en]?.[lang]) || en
}

/** A translated sentence with {name} slots filled by plain values. */
export function fmt(text: string, vars: Record<string, string | number>): string {
  return text.replace(/\{(\w+)\}/g, (all, k: string) => (k in vars ? String(vars[k]) : all))
}

/** A translated sentence with {name} slots filled by elements (links, buttons). */
export function fill(text: string, parts: Record<string, ReactNode>): ReactNode {
  return createElement(Fragment, null, ...text.split(/(\{\w+\})/).map((seg, i) => {
    const m = /^\{(\w+)\}$/.exec(seg)
    return createElement(Fragment, { key: i }, m && m[1] in parts ? parts[m[1]] : seg)
  }))
}

/** Current language, a translator, and a setter. Also sets lang/dir on <html>. */
export function useUi(): { lang: UiLang; t: (en: string) => string; setLang: (l: UiLang) => void } {
  const [lang, setState] = useState<UiLang>('en')
  useEffect(() => {
    setState(readLang())
    const sync = () => setState(readLang())
    window.addEventListener(EVENT, sync)
    window.addEventListener('storage', sync)
    return () => { window.removeEventListener(EVENT, sync); window.removeEventListener('storage', sync) }
  }, [])
  useEffect(() => {
    const r = document.documentElement
    r.lang = lang
    r.dir = lang === 'ar' ? 'rtl' : 'ltr'
  }, [lang])
  const setLang = useCallback((l: UiLang) => {
    try { localStorage.setItem(KEY, l) } catch { /* private mode: the choice lasts this tab */ }
    window.dispatchEvent(new Event(EVENT))
  }, [])
  const t = useCallback((en: string) => translate(lang, en), [lang])
  return { lang, t, setLang }
}
