OptiServe Mission Orders (ODM) - InfinityFree Hosting Package
=============================================================

1. In InfinityFree Control Panel -> MySQL Databases, create your database and note:
   - MySQL Host Name (e.g. sql123.infinityfree.com)
   - Database Name (e.g. if0_12345678_odm)
   - MySQL User Name (e.g. if0_12345678)
   - MySQL Password (your vPanel password)
2. Edit api/config.local.php with those 4 values.
3. Open phpMyAdmin for that database and import "database.sql".
   (If upgrading an existing database, run:
    ALTER TABLE mission_orders ADD COLUMN self_drive TINYINT(1) NOT NULL DEFAULT 1 AFTER authorized_by;)
4. Upload all files (including .htaccess and api/.htaccess) into your domain's htdocs/ folder.
5. Open your site URL and perform one hard refresh (Ctrl+Shift+R) if you previously loaded an older version.
