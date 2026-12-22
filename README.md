# TV Kumanda (Android TV / Google TV)

IP yazmadan, fiziksel kumanda olmadan Android TV, Google TV ve LG webOS TV'yi telefondan yönetir.

## Kullanım
1. Telefon ve TV aynı Wi-Fi'da, TV açık.
2. Uygulama açılınca TV'ler kendiliğinden listelenir (mDNS: _androidtvremote2._tcp).
3. **Eşleştir**'e dokun. TV ekranında 6 karakterlik kod çıkar; uygulamaya yaz.
4. Eşleşme bir kez yapılır. Sonraki açılışlarda son TV'ye kendiliğinden bağlanır.

## APK alma (bilgisayarsız)
1. github.com'da yeni depo aç, bu klasörün içindekileri (.github dahil) yükle.
2. Actions > APK > Run workflow. Bitince "TVKumanda-APK" çıktısını indir, zip'ten app-debug.apk'yı çıkarıp kur.

## LG webOS
- TV otomatik bulunur (SSDP). Eşleştirirken TV ekranında 8 haneli PIN çıkar, uygulamaya yaz.
- PIN yerine TV bir onay penceresi gösterirse TV'nin üzerindeki düğmeyle onayla.
- TV'de LG Connect Apps / mobil bağlantı açık olmalı (Genel > Mobil TV açık veya Ağ ayarları).
- Kapalı TV'yi uygulamadan açma yok (Wake-on-LAN eklenmedi).

## Notlar
- Cihaz listede çıkmazsa (bazı router'lar mDNS'i engeller) "IP ile bağlan" kutusunu kullan.
- "Yeniden eşleştir": TV'den eşleşme silindiyse.
- Bu sürümde yazı yazma (klavye) ve sesli arama yok.
