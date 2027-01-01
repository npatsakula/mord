# Mord — العربية (ar-SA, RTL)

brand-subtitle = سجّان الزنازين السماوية
sidebar-section = قلعة آيري
nav-sky-cells = الزنازين النشطة
nav-warrants = الأوامر المحفوظة
nav-cell-keys = مفاتيح الشبكة
nav-dungeon-log = سجل المحرك
engine-kernel-enforcing = عزل على مستوى النواة
engine-bridge-enforcing = جسر العزل نشط
language-label = اللغة

page-apps-title = الزنازين النشطة
page-profiles-title = الأوامر المحفوظة
page-interfaces-title = مفاتيح الشبكة والواجهات
page-engine-title = سجل المحرك والحالة
apps-subtitle = { $running } معزول • { $configured } مفاتيح جاهزة
profiles-subtitle = { $count } إعدادات محفوظة
interfaces-subtitle = { $configured } مُعدّة • { $unconfigured } غير مُعدّة
btn-tray = الشريط
btn-refresh = تحديث
btn-cage-app = عزل تطبيق

kpi-prisoners = التطبيقات المعزولة
kpi-keys-ready = الاتصالات الجاهزة
kpi-scoped-dns = DNS معزول جاهز
kpi-enforcement = وضع العزل
kpi-kernel-mode = وضع النواة
kpi-bridge-mode = وضع الجسر
kpi-dns-sub = واجهات تحتوي على بيانات DNS
kpi-total-tracked = إجمالي { $count } تطبيقات
kpi-vpn-up = { $count } أنفاق VPN متصلة
panel-managed-apps = التطبيقات المُدارة وإعداداتها النشطة
filter-apps-placeholder = تصفية التطبيقات، الاتصالات، البروكسي...
btn-clear-exited = مسح المنتهية
empty-cells-title = الزنازين السماوية فارغة
empty-cells-body = أطلق تطبيقاً داخل زنزانة مرتبطة بنفق VPN أو واجهة شبكة أو بروكسي HTTP/SOCKS5.
btn-throw-in-cell = عزل تطبيق جديد
col-app = التطبيق
col-connection = الاتصال / البروكسي
col-traffic = حركة البيانات
col-dns = DNS
col-pid = المعرف PID
col-status = الحالة
col-uptime = مدة التشغيل
col-actions = إجراءات
status-running = يعمل
status-exited = منتهٍ
status-sealed = مغلق شبكياً
status-running-sealed = يعمل (الشبكة متوقفة)
btn-stop = إيقاف
btn-kill = إنهاء فوري
btn-inspect = فحص
btn-relaunch = إعادة التشغيل
badge-docker = Docker
rules-badge = { $count ->
    [one] +1 قاعدة
    [two] +2 قاعدتان
    [few] +{ $count } قواعد
   *[other] +{ $count } قاعدة
}
active-rules-count = { $count ->
    [one] قاعدة واحدة نشطة
    [two] قاعدتان نشطتان
    [few] { $count } قواعد نشطة
   *[other] { $count } قاعدة نشطة
}

seal-banner-title = الزنزانة مغلقة — الشبكة متوقفة مؤقتاً
seal-banner-sub = تم حظر كافة الاتصالات الصادرة وقطع المقابس النشطة حتى تنهي التعديل وتفتح العزل.
btn-seal-network = إيقاف الشبكة
btn-unseal = فتح الشبكة
btn-live-edit = تعديل فوري للتوجيه
btn-edit-rules = تعديل القواعد
auto-seal-label = إيقاف الشبكة تلقائياً أثناء التعديل (منع التسريب)
live-edit-title = تحديث التوجيه أثناء التشغيل
badge-zero-restart = دون إعادة تشغيل
label-default-egress = المخرج الافتراضي
tab-conn-vpn = اتصال / VPN
tab-proxy = بروكسي
label-dns-policy = سياسة DNS
tab-dns-auto = تلقائي
tab-dns-custom = مخصص
tab-dns-system = النظام
label-split-routes = قواعد التقسيم، Docker المحلي و VPN الشركات
label-moon-door-short = قاطع التسريب (Moon Door)
label-sever-sockets = قطع الاتصالات المفتوحة عند التطبيق
desc-sever-sockets = إنهاء الاتصالات المستمرة فوراً لينتقل التطبيق إلى المسار الجديد
btn-cancel = إلغاء
btn-apply-live = تطبيق فوري
btn-apply-unseal = تطبيق وفتح الشبكة
sec-process-runtime = حالة العملية
sec-traffic = الإحصائيات والاتصالات
sec-egress-dns = ربط الشبكة و DNS
sec-launch-config = إعدادات التشغيل
sec-split-rules = قواعد التوجيه المقسم
stat-downloaded = ↓ تنزيل
stat-uploaded = ↑ رفع
stat-idle = خامل
stat-stopped = متوقف
btn-save-warrant = حفظ كأمر جاهز
btn-warrant-saved = تم الحفظ

preset-allow-docker = + السماح بـ Docker المحلي
preset-local-lan = + الشبكة المحلية LAN
route-priority-hint = من الأعلى للأسفل · أول تطابق يفوز
route-empty-hint = لا توجد قواعد تقسيم — 100% من البيانات تمر عبر الاتصال الافتراضي.
route-smart-placeholder = 172.17.0.0/16, *.corp.internal
route-label-placeholder = وصف اختياري (مثل: Docker المحلي)
route-action-direct = مباشر (المضيف)
route-action-conn = اتصال / VPN
route-action-proxy = بروكسي HTTP / SOCKS5
route-action-block = حظر (Moon Door)
route-direct-hint = تجاوز الـ VPN عبر جدول توجيه الجهاز مباشرة
route-block-hint = حظر الوجهات المطابقة بشكل كامل
btn-add-rule = إضافة

launcher-title = إطلاق تطبيق داخل زنزانة
launcher-desc = اربط تطبيقاً أو أمراً بأحد مفاتيح الشبكة المُعدّة (أنفاق VPN أو واجهات أو بروكسي).
step-1-app = 1. التطبيق أو الأمر
step-2-egress = 2. اتصال الخروج
tab-installed = التطبيقات المثبتة
tab-custom-cmd = أمر مخصص
quick-docker-title = السماح بالوصول إلى Docker المحلي
quick-docker-desc = توجيه شبكات Docker الفرعية (172.17/16 و 192.168.65/24) و *.docker.internal مباشرة للمضيف
advanced-section-title = متقدم: قواعد التقسيم، DNS المخصص، والبدء مغلقاً
moon-door-title = قاطع التسريب الصارم (Moon Door)
moon-door-desc = في حال انقطاع النفق يتم منع أي انتقال تلقائي لواجهة أخرى
start-sealed-title = البدء مع إيقاف الشبكة مؤقتاً
start-sealed-desc = تشغيل التطبيق بدون شبكة حتى تنتهي من ضبط القواعد وتفتحه
optional-warrant-label = اختياري: حفظ كإعداد جاهز
optional-warrant-placeholder = اسم الإعداد (مثال: متصفح العمل)
btn-lock-in-cell = إغلاق في الزنزانة
search-conns-placeholder = ابحث بالاسم أو VPN أو IP...

empty-profiles-title = لا توجد إعدادات محفوظة
empty-profiles-body = احفظ إعدادات التطبيق والشبكة وقواعد التقسيم لتشغيلها بنقرة واحدة.
btn-create-in-launcher = إنشاء إعداد جديد
btn-launch = تشغيل

sec-configured-conns = الاتصالات المُعدّة
sec-configured-sub = الواجهات المُسمّاة وأنفاق VPN المعزولة الجاهزة للاستخدام
sec-detected-vpns = عملاء VPN المكتشفون على الجهاز
sec-unconfigured-ifaces = واجهات النظام غير المُعدّة
btn-import-conf = استيراد .conf / .ovpn
btn-configure = إعداد
btn-connect = اتصال
btn-open = فتح
route-default-label = المسار الافتراضي
search-ifaces-placeholder = بحث عن واجهة، IP، DNS...

sec-engine-status = حالة محرك الشبكة
sec-install-modes = أوضاع التثبيت والعزل
sec-event-log = سجل أحداث المحرك
btn-recheck-engine = إعادة الفحص
