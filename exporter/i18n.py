"""Texts the exporter puts into label values that dashboards and alerts show to people.

Language comes from KEENETIC_LANG (tr, en, ru; default en). Label values that queries
filter on are language-independent codes (scope="cloud", ended="ongoing", group_id=...);
only descriptive labels (durations, app categories, traceroute summaries) are translated.
Metric HELP texts and the exporter's own log are English.
"""
import os

LANGS = ("tr", "en", "ru")
LANG = os.environ.get("KEENETIC_LANG", "en").strip().lower()
if LANG not in LANGS:
    LANG = "en"

TEXTS = {
    "controller_name": ("Ana router", "Main router", "Основной роутер"),
    "isp_suffix": (" (İSS)", " (ISP)", " (провайдер)"),
    "hidden_ssid": ("(gizli)", "(hidden)", "(скрытая)"),
    "unclassified": ("Sınıflandırılmamış", "Unclassified", "Без категории"),
    "via_browser": ("tarayıcı", "browser", "браузер"),
    "via_app": ("mobil uygulama", "mobile app", "мобильное приложение"),
    "via_cloud": ("Keenetic bulutu", "Keenetic cloud", "облако Keenetic"),
    "channel_stable": ("Kararlı", "Stable", "Основной"),
    "channel_preview": ("Önizleme", "Preview", "Тестовый"),
    "channel_draft": ("Geliştirici", "Developer", "Для разработчиков"),
    "trace_unresolved": ("hedef adı çözülemedi", "could not resolve the target name",
                         "не удалось определить адрес цели"),
    "trace_no_reply": ("router'dan sonra hiçbir durak yanıt vermedi", "no hop replied after the router",
                       "после роутера не ответил ни один узел"),
    "trace_reached": ("hedefe ulaşıldı (yalnız denenen bağlantı noktası yanıt vermiyor)",
                      "target reached (only the tested port does not answer)",
                      "цель достигнута (не отвечает только проверяемый порт)"),
    "trace_after_hop": ("{hop}. durak {addr} sonrası", "after hop {hop} {addr}", "после узла {hop} {addr}"),
    "trace_no_internet": ("internet bağlantısı yok", "no internet connection", "нет подключения к интернету"),
    "international": ("Yurt dışı", "International", "Зарубежные"),
    # Süre birimleri: gün, saat, dakika, "1 dakikadan az"
    "unit_day": ("gün", "d", "д"),
    "unit_hour": ("saat", "h", "ч"),
    "unit_min": ("dk", "min", "мин"),
    "under_min": ("1 dk'dan az", "< 1 min", "< 1 мин"),
}

# Router'ın uygulama kategorisi -> (dilden bağımsız kod, tr, en, ru)
APP_GROUPS = {
    "Uncategorized": ("unclassified", "Sınıflandırılmamış", "Unclassified", "Без категории"),
    "Encrypted": ("encrypted", "Şifreli", "Encrypted", "Зашифрованный"),
    "Cloud and CDN Services": ("cloud_cdn", "Bulut ve CDN", "Cloud and CDN", "Облако и CDN"),
    "Artificial Intelligence": ("ai", "Yapay zekâ", "AI", "ИИ"),
    "Advertisement and Analytic Services": ("ads", "Reklam ve analiz", "Ads and analytics", "Реклама и аналитика"),
    "Network Management": ("network_mgmt", "Ağ yönetimi", "Network management", "Управление сетью"),
    "Organizers": ("organizers", "Düzenleyiciler", "Organizers", "Органайзеры"),
    "Mail": ("mail", "E-posta", "Email", "Почта"),
    "Development Tools and Services": ("dev_tools", "Geliştirme araçları", "Developer tools", "Инструменты разработки"),
    "M2M and IoT": ("iot", "Akıllı cihazlar (IoT)", "Smart devices (IoT)", "Умные устройства (IoT)"),
    "Tunnel": ("tunnel_vpn", "Tünel / VPN", "Tunnel / VPN", "Туннель / VPN"),
    "Messaging": ("messaging", "Mesajlaşma", "Messaging", "Мессенджеры"),
    "Social Networking": ("social_networks", "Sosyal ağ", "Social networks", "Социальные сети"),
    "Video Streaming": ("video_streaming", "Video yayını", "Video streaming", "Видеостриминг"),
    "Audio Streaming": ("audio", "Müzik ve ses", "Music and audio", "Музыка и аудио"),
    "Audio Entertainment": ("audio", "Müzik ve ses", "Music and audio", "Музыка и аудио"),
    "Gaming": ("gaming", "Oyun", "Gaming", "Игры"),
    "Web Browsing": ("web", "Web", "Web", "Веб"),
    "File Transfer": ("file_transfer", "Dosya aktarımı", "File transfer", "Передача файлов"),
    "Filetransfer": ("file_transfer", "Dosya aktarımı", "File transfer", "Передача файлов"),
    "Software Updates": ("software_updates", "Yazılım güncellemeleri", "Software updates", "Обновления ПО"),
    "VoIP": ("voip_calls", "Sesli/görüntülü arama", "Voice and video calls", "Голосовые и видеозвонки"),
    "Remote Access": ("remote_access", "Uzaktan erişim", "Remote access", "Удалённый доступ"),
    "Shopping": ("shopping", "Alışveriş", "Shopping", "Покупки"),
    "News": ("news", "Haber", "News", "Новости"),
    "Peer to Peer": ("p2p", "P2P", "P2P", "P2P"),
    "Search Engines": ("search", "Arama motorları", "Search engines", "Поисковые системы"),
    "Social": ("social", "Sosyal", "Social", "Соцсети"),
    "App-Stores and OS Updates": ("app_stores", "Uygulama mağazaları ve güncellemeler", "App stores and updates",
                                  "Магазины приложений и обновления"),
    "Business": ("business", "İş uygulamaları", "Business apps", "Бизнес-приложения"),
    "Enterprise Services": ("enterprise", "Kurumsal servisler", "Enterprise services", "Корпоративные сервисы"),
    "Voice over IP": ("internet_phone", "İnternet telefonu", "Internet telephony", "IP-телефония"),
    "Streaming": ("streaming", "Video ve yayın", "Video and streaming", "Видео и стриминг"),
    "Browsers": ("browsers", "Tarayıcılar", "Browsers", "Браузеры"),
    "Conference": ("conference", "Görüntülü toplantı", "Video conferencing", "Видеоконференции"),
    "Health and Fitness": ("health_fitness", "Sağlık ve spor", "Health and fitness", "Здоровье и фитнес"),
    "Device Security": ("device_security", "Cihaz güvenliği", "Device security", "Безопасность устройств"),
}

_I = LANGS.index(LANG)


def t(key, **kw):
    text = TEXTS[key][_I]
    return text.format(**kw) if kw else text


def app_group(name):
    """Router kategorisi -> (kod, seçili dildeki ad). Bilinmeyen kategori olduğu gibi kalır."""
    g = APP_GROUPS.get(name)
    if g:
        return g[0], g[1 + _I]
    return name.lower().replace(" ", "_"), name


def duration(seconds):
    """Süre metni: "1 gün 17 saat", "14 saat 20 dk", "35 dk" (seçili dilde).
    Grafana'nın süre birimleri yalnız İngilizce. Metin etiket olarak verildiği için
    her değişiklik yeni bir seri açar; bu yüzden 1 saati geçince 5 dk'lık adımlarla
    (aşağı yuvarlanır), 1 günü geçince saatlik değişir."""
    d_, h_, m_ = t("unit_day"), t("unit_hour"), t("unit_min")
    m = int(seconds) // 60
    d, h = divmod(m // 60, 24)
    if d:
        return f"{d} {d_} {h} {h_}" if h else f"{d} {d_}"
    if h:
        m5 = m % 60 // 5 * 5
        return f"{h} {h_} {m5} {m_}" if m5 else f"{h} {h_}"
    return f"{m} {m_}" if m else t("under_min")


def minutes(seconds):
    """Kesinti süresi dakika hassasiyetinde: "1 saat 12 dk", "36 dk" (seçili dilde)."""
    h_, m_ = t("unit_hour"), t("unit_min")
    h, m = divmod(round(seconds / 60), 60)
    if h:
        return f"{h} {h_} {m} {m_}" if m else f"{h} {h_}"
    return f"{m} {m_}" if m else t("under_min")


_GROUP_IDS = {g[1 + _I]: g[0] for g in APP_GROUPS.values()}


def group_id(name):
    """Seçili dildeki kategori adı -> dilden bağımsız kod (uyarı kuralları bu kodla süzer)."""
    return _GROUP_IDS.get(name) or name.lower().replace(" ", "_")
