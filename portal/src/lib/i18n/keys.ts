// API Keys, in 11 languages: en, fr, de, es, it, pt, pl, ru, zh, ja, ar.
// "Status" comes from the chrome catalog. Code samples stay as they are.
// Machine-assisted drafts, no native-speaker review yet.
import type { Rows } from './rows'

const R = (...v: string[]) => v

export const KEYS_ROWS: Rows = [
  R('Copied', 'Copié', 'Kopiert', 'Copiado', 'Copiato', 'Copiado', 'Skopiowano', 'Скопировано', '已复制', 'コピーしました', 'تم النسخ'),
  R('Copy', 'Copier', 'Kopieren', 'Copiar', 'Copia', 'Copiar', 'Kopiuj', 'Копировать', '复制', 'コピー', 'نسخ'),
  R('Create API Key', 'Créer une clé API', 'API-Schlüssel erstellen', 'Crear clave de API', 'Crea chiave API', 'Criar chave de API', 'Utwórz klucz API', 'Создать API-ключ', '创建 API 密钥', 'API キーを作成', 'إنشاء مفتاح API'),
  R('Label', 'Libellé', 'Bezeichnung', 'Etiqueta', 'Etichetta', 'Rótulo', 'Etykieta', 'Название', '名称', 'ラベル', 'التسمية'),
  R('Production, Staging…', 'Production, préproduction…', 'Produktion, Staging …', 'Producción, pruebas…', 'Produzione, staging…', 'Produção, homologação…', 'Produkcja, testy…', 'Продакшен, тест…', '生产、测试…', '本番、ステージング…', 'الإنتاج، الاختبار…'),
  R('Rate limit', 'Limite de débit', 'Ratenlimit', 'Límite de frecuencia', 'Limite di frequenza', 'Limite de taxa', 'Limit żądań', 'Лимит запросов', '速率限制', 'レート制限', 'حد المعدل'),
  R('(req/min)', '(req./min)', '(Anfr./Min.)', '(sol./min)', '(rich./min)', '(req./min)', '(żądań/min)', '(запр./мин)', '（次/分钟）', '（回/分）', '(طلب/دقيقة)'),
  R('{n} req/min', '{n} req./min', '{n} Anfr./Min.', '{n} sol./min', '{n} rich./min', '{n} req./min', '{n} żądań/min', '{n} запр./мин', '{n} 次/分钟', '{n} 回/分', '{n} طلب/دقيقة'),
  R('Failed to create key.', 'Impossible de créer la clé.', 'Schlüssel konnte nicht erstellt werden.', 'No se pudo crear la clave.', 'Impossibile creare la chiave.', 'Não foi possível criar a chave.', 'Nie udało się utworzyć klucza.', 'Не удалось создать ключ.', '创建密钥失败。', 'キーを作成できませんでした。', 'تعذّر إنشاء المفتاح.'),
  R('Cancel', 'Annuler', 'Abbrechen', 'Cancelar', 'Annulla', 'Cancelar', 'Anuluj', 'Отмена', '取消', 'キャンセル', 'إلغاء'),
  R('Create Key', 'Créer la clé', 'Schlüssel erstellen', 'Crear clave', 'Crea chiave', 'Criar chave', 'Utwórz klucz', 'Создать ключ', '创建密钥', 'キーを作成', 'إنشاء المفتاح'),
  R('API Key Created', 'Clé API créée', 'API-Schlüssel erstellt', 'Clave de API creada', 'Chiave API creata', 'Chave de API criada', 'Klucz API utworzony', 'API-ключ создан', 'API 密钥已创建', 'API キーを作成しました', 'تم إنشاء مفتاح API'),
  R('Save this now — it will only be shown once', 'Enregistrez-la maintenant : elle ne sera affichée qu’une fois', 'Jetzt speichern – er wird nur einmal angezeigt', 'Guárdala ahora: solo se mostrará una vez', 'Salvala ora: verrà mostrata una sola volta', 'Salve agora — ela só será exibida uma vez', 'Zapisz go teraz — zostanie pokazany tylko raz', 'Сохраните сейчас — ключ показывается только один раз', '请立即保存——仅显示这一次', '今すぐ保存してください。表示は一度だけです', 'احفظه الآن — لن يُعرض إلا مرة واحدة'),
  R('I’ve saved it', 'Je l’ai enregistrée', 'Gespeichert', 'Ya la guardé', 'L’ho salvata', 'Já salvei', 'Zapisałem', 'Я сохранил', '我已保存', '保存しました', 'لقد حفظته'),
  R('Use these keys in the {header} header to authenticate requests.', 'Utilisez ces clés dans l’en-tête {header} pour authentifier les requêtes.', 'Verwenden Sie diese Schlüssel im Header {header}, um Anfragen zu authentifizieren.', 'Usa estas claves en la cabecera {header} para autenticar las solicitudes.', 'Usa queste chiavi nell’intestazione {header} per autenticare le richieste.', 'Use estas chaves no cabeçalho {header} para autenticar as solicitações.', 'Używaj tych kluczy w nagłówku {header}, aby uwierzytelniać żądania.', 'Передавайте эти ключи в заголовке {header} для аутентификации запросов.', '在 {header} 请求头中使用这些密钥来验证请求。', 'リクエストの認証には、{header} ヘッダーでこれらのキーを使用します。', 'استخدم هذه المفاتيح في الترويسة {header} لمصادقة الطلبات.'),
  R('New Key', 'Nouvelle clé', 'Neuer Schlüssel', 'Nueva clave', 'Nuova chiave', 'Nova chave', 'Nowy klucz', 'Новый ключ', '新建密钥', '新しいキー', 'مفتاح جديد'),
  R('No API keys yet', 'Aucune clé API pour l’instant', 'Noch keine API-Schlüssel', 'Aún no hay claves de API', 'Ancora nessuna chiave API', 'Ainda não há chaves de API', 'Brak kluczy API', 'API-ключей пока нет', '暂无 API 密钥', 'API キーはまだありません', 'لا توجد مفاتيح API بعد'),
  R('Create your first key', 'Créez votre première clé', 'Ersten Schlüssel erstellen', 'Crea tu primera clave', 'Crea la tua prima chiave', 'Crie sua primeira chave', 'Utwórz pierwszy klucz', 'Создайте первый ключ', '创建您的第一个密钥', '最初のキーを作成', 'أنشئ مفتاحك الأول'),
  R('Key', 'Clé', 'Schlüssel', 'Clave', 'Chiave', 'Chave', 'Klucz', 'Ключ', '密钥', 'キー', 'المفتاح'),
  R('Created', 'Créée le', 'Erstellt', 'Creada', 'Creata', 'Criada em', 'Utworzono', 'Создан', '创建时间', '作成日', 'تاريخ الإنشاء'),
  R('Active', 'Active', 'Aktiv', 'Activa', 'Attiva', 'Ativa', 'Aktywny', 'Активен', '有效', '有効', 'نشط'),
  R('Revoked', 'Révoquée', 'Widerrufen', 'Revocada', 'Revocata', 'Revogada', 'Unieważniony', 'Отозван', '已撤销', '無効化済み', 'ملغى'),
  R('Revoke', 'Révoquer', 'Widerrufen', 'Revocar', 'Revoca', 'Revogar', 'Unieważnij', 'Отозвать', '撤销', '無効化', 'إلغاء'),
  R('Revoke key "{label}"? This cannot be undone.', 'Révoquer la clé « {label} » ? Cette action est irréversible.', 'Schlüssel „{label}“ widerrufen? Das lässt sich nicht rückgängig machen.', '¿Revocar la clave «{label}»? No se puede deshacer.', 'Revocare la chiave «{label}»? L’operazione non è reversibile.', 'Revogar a chave “{label}”? Isso não pode ser desfeito.', 'Unieważnić klucz „{label}”? Tego nie można cofnąć.', 'Отозвать ключ «{label}»? Это нельзя отменить.', '撤销密钥“{label}”？此操作无法撤消。', 'キー「{label}」を無効化しますか？元に戻せません。', 'إلغاء المفتاح «{label}»؟ لا يمكن التراجع عن ذلك.'),
  R('Quick start', 'Démarrage rapide', 'Schnellstart', 'Inicio rápido', 'Avvio rapido', 'Início rápido', 'Szybki start', 'Быстрый старт', '快速开始', 'クイックスタート', 'بدء سريع'),
]
