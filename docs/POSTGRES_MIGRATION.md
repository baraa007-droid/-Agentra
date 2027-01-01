# الانتقال من SQLite إلى PostgreSQL

## الحالة
- SQLite هو الافتراضي بلا تبعيات. عند ضبط `DATABASE_URL` على رابط
  `postgres://` أو `postgresql://` يستخدم التطبيق طبقة psycopg الاختيارية
  في `database.py` (ثبّت `requirements-postgres.txt`؛ صورة Docker تثبته).
- الطبقة تترجم SQL التطبيق الحالي: `?` إلى `%s`، و`INSERT OR IGNORE` إلى
  `ON CONFLICT DO NOTHING`، و`BEGIN IMMEDIATE` إلى قفل استشاري داخل
  المعاملة (`pg_advisory_xact_lock`) لتسلسل مقاطع منع تعارض الحجز،
  و`PRAGMA table_info` إلى `information_schema`، و`lastrowid` إلى
  `RETURNING id`.
- `db/postgres/003_runtime_schema.sql` مخطط متوافق مع جداول/أعمدة
  `server.py` الحالية حتى يعمل التطبيق دون تغيير. أما
  `001_schema.sql` فهو التصميم المستهدف المقوّى (مفاتيح مركبة بعزل
  شركة، `timestamptz`، قيود استبعاد للتعارض) ويُعتمد لاحقاً بترحيل
  مراجع منفصل، لا بتعديل صامت.
- **لم يُنفذ شيء من هذا على PostgreSQL حي في هذا المستودع.** الأدلة
  الحالية: اختبارات وحدات/محاكاة psycopg وهمي في
  `tests/test_postgres_backup.py` وتحقق SQL نصي. يلزم تشغيل staging
  فعلي قبل أي ادعاء جاهزية PostgreSQL.

## أداة الترحيل
`DATABASE_URL` يأتي من مدير أسرار المنصة فقط، لا من سطر الأوامر:
```bash
DATABASE_URL=postgres://... python3 tools/postgres_migrate.py apply-schema
DATABASE_URL=postgres://... python3 tools/postgres_migrate.py migrate --source /data/agentra.db --dry-run
DATABASE_URL=postgres://... python3 tools/postgres_migrate.py migrate --source /data/agentra.db
DATABASE_URL=postgres://... python3 tools/postgres_migrate.py verify --source /data/agentra.db
```
- الترحيل يحفظ المعرفات، ينسخ الأعمدة المشتركة فقط بترتيب علاقات منطقي،
  يعيد ضبط تسلسلات الهوية، ويرفض الكتابة في هدف غير فارغ دون
  `--allow-nonempty` صريح.
- التحقق يقارن عدّ كل جدول وبصمة SHA-256 لصفوفه القانونية بين المصدر
  والهدف، ويفحص علاقات معروفة بحثاً عن صفوف يتيمة.

## نسخ احتياطي خارجي مشفر
`tools/external_backup.py` يرفع نسخة مشفرة من جهة العميل إلى تخزين
متوافق S3 (توقيع SigV4، عنونة path-style): مفاتيح مشتقة بـscrypt،
تشفير ChaCha20، ومصادقة HMAC-SHA256 (encrypt-then-MAC)؛ المزود لا يرى
إلا نصاً مشفراً. الإعداد من البيئة فقط: `AGENTRA_BACKUP_PASSPHRASE`
أو `AGENTRA_BACKUP_KEY` و`AGENTRA_BACKUP_S3_*` (انظر `.env.example`).
```bash
python3 tools/external_backup.py verify-local
python3 tools/external_backup.py upload
python3 tools/external_backup.py download --key agentra/agentra.db.<ts>.enc --out /tmp/restore.db
```
لم يُضبط أو يُختبر أي bucket حقيقي؛ العقد مختبر ضد mock HTTP محلي فقط.
يلزم اختبار استعادة دوري مجدول على staging وسياسة احتفاظ/حذف قبل
الاعتماد عليه، وPITR يبقى مسؤولية مزود PostgreSQL.

## خطة قطع آمنة
1. تجميد كتابة قصير أو نافذة صيانة، ونسخة SQLite موثقة ومشفرة خارجياً.
2. PostgreSQL staging بالإصدار نفسه المقصود للإنتاج؛ `apply-schema`
   ثم `migrate --dry-run` ثم `migrate` ثم `verify` على نسخة بيانات.
3. تشغيل التطبيق بـ`DATABASE_URL` على staging: كل الاختبارات، تقييم
   200، حمل، رحلة حجز/تعارض متزامنة، ونسخ/استعادة.
4. إصلاح أي اختلاف كترحيل جديد موثق، ثم قطع تدريجي مع خطة رجوع
   (إلغاء `DATABASE_URL` يعيد SQLite).
5. إبقاء SQLite للقراءة فقط فترة متفق عليها، ثم أرشفة مشفرة وحذف وفق
   سياسة الاحتفاظ.

## ما لم يُختبر بعد
تنفيذ SQL والترحيل على PostgreSQL حي، أداء الفهارس، pgvector، RLS،
PITR، bucket نسخ حقيقي واستعادة مجدولة، واعتماد مخطط `001` المقوّى.
