// Overview (request statistics), in 11 languages: en, fr, de, es, it, pt, pl, ru, zh, ja, ar.
// Flag names come from the gateway and stay as they are. Machine-assisted drafts.
import type { Rows } from './rows'

const R = (...v: string[]) => v

export const OVERVIEW_ROWS: Rows = [
  R('Low', 'Faible', 'Niedrig', 'Bajo', 'Basso', 'Baixo', 'Niskie', 'Низкий', '低', '低', 'منخفض'),
  R('Medium', 'Moyen', 'Mittel', 'Medio', 'Medio', 'Médio', 'Średnie', 'Средний', '中', '中', 'متوسط'),
  R('High', 'Élevé', 'Hoch', 'Alto', 'Alto', 'Alto', 'Wysokie', 'Высокий', '高', '高', 'مرتفع'),
  R('Block', 'Blocage', 'Blockiert', 'Bloqueo', 'Blocco', 'Bloqueio', 'Blokada', 'Блокировка', '拦截', 'ブロック', 'حظر'),
  R('Total Requests', 'Requêtes totales', 'Anfragen gesamt', 'Solicitudes totales', 'Richieste totali', 'Total de solicitações', 'Wszystkie żądania', 'Всего запросов', '请求总数', 'リクエスト総数', 'إجمالي الطلبات'),
  R('last 30 days', '30 derniers jours', 'letzte 30 Tage', 'últimos 30 días', 'ultimi 30 giorni', 'últimos 30 dias', 'ostatnie 30 dni', 'за 30 дней', '最近 30 天', '過去 30 日間', 'آخر 30 يومًا'),
  R('Allowed', 'Autorisées', 'Zugelassen', 'Permitidas', 'Consentite', 'Permitidas', 'Dozwolone', 'Пропущено', '已放行', '許可', 'مسموح بها'),
  R('{n}% pass rate', 'Taux de passage : {n} %', 'Durchlassrate: {n} %', 'Tasa de paso: {n} %', 'Tasso di passaggio: {n}%', 'Taxa de aprovação: {n}%', 'Odsetek przepuszczonych: {n}%', 'Доля пропущенных: {n}%', '放行率 {n}%', '通過率 {n}%', 'نسبة السماح: {n}%'),
  R('Blocked', 'Bloquées', 'Blockiert', 'Bloqueadas', 'Bloccate', 'Bloqueadas', 'Zablokowane', 'Заблокировано', '已拦截', 'ブロック済み', 'محظورة'),
  R('{n}% block rate', 'Taux de blocage : {n} %', 'Blockrate: {n} %', 'Tasa de bloqueo: {n} %', 'Tasso di blocco: {n}%', 'Taxa de bloqueio: {n}%', 'Odsetek blokad: {n}%', 'Доля блокировок: {n}%', '拦截率 {n}%', 'ブロック率 {n}%', 'نسبة الحظر: {n}%'),
  R('Threats Flagged', 'Menaces signalées', 'Markierte Bedrohungen', 'Amenazas señaladas', 'Minacce segnalate', 'Ameaças sinalizadas', 'Oznaczone zagrożenia', 'Отмеченные угрозы', '已标记威胁', '検出された脅威', 'التهديدات المُعلَّمة'),
  R('unique signals', 'signaux distincts', 'eindeutige Signale', 'señales únicas', 'segnali distinti', 'sinais únicos', 'unikalne sygnały', 'уникальных сигналов', '不同信号', '固有シグナル', 'إشارات مميزة'),
  R('Request Volume', 'Volume de requêtes', 'Anfragevolumen', 'Volumen de solicitudes', 'Volume di richieste', 'Volume de solicitações', 'Liczba żądań', 'Объём запросов', '请求量', 'リクエスト量', 'حجم الطلبات'),
  R('Last 30 days', '30 derniers jours', 'Letzte 30 Tage', 'Últimos 30 días', 'Ultimi 30 giorni', 'Últimos 30 dias', 'Ostatnie 30 dni', 'За последние 30 дней', '最近 30 天', '過去 30 日間', 'آخر 30 يومًا'),
  R('Risk Distribution', 'Répartition des risques', 'Risikoverteilung', 'Distribución del riesgo', 'Distribuzione del rischio', 'Distribuição de risco', 'Rozkład ryzyka', 'Распределение рисков', '风险分布', 'リスク分布', 'توزيع المخاطر'),
  R('Top Threat Signals', 'Principaux signaux de menace', 'Häufigste Bedrohungssignale', 'Principales señales de amenaza', 'Principali segnali di minaccia', 'Principais sinais de ameaça', 'Najczęstsze sygnały zagrożeń', 'Главные сигналы угроз', '主要威胁信号', '主な脅威シグナル', 'أبرز إشارات التهديد'),
  R('allowed', 'autorisées', 'zugelassen', 'permitidas', 'consentite', 'permitidas', 'dozwolone', 'пропущено', '放行', '許可', 'مسموح بها'),
  R('blocked', 'bloquées', 'blockiert', 'bloqueadas', 'bloccate', 'bloqueadas', 'zablokowane', 'заблокировано', '拦截', 'ブロック', 'محظورة'),
]
