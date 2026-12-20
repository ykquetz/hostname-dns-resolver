import re
import os
import json
import socket
import sys
from datetime import datetime

ogrenci_no = "250401013"
zaman_asimi_sn = 3.0
esik_sure_ms = int(ogrenci_no[-2:])
gunluk_dosyasi = "dns_gunlugu.json"
rakam_nokta_deseni = re.compile(r"^[0-9.]+$")
alan_adi_deseni = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$")

def girdi_tipini_belirle(hedef):
    temiz_hedef = hedef.strip()
    if temiz_hedef == "":
        return "gecersiz"
    if rakam_nokta_deseni.match(temiz_hedef):
        parcalar = temiz_hedef.split(".")
        if len(parcalar) != 4:
            return "gecersiz"
        for parca in parcalar:
            if parca == "":
                return "gecersiz"
            if len(parca) > 1 and parca[0] == "0":
                return "gecersiz"
            if int(parca) > 255:
                return "gecersiz"
        return "ip"
    if alan_adi_deseni.match(temiz_hedef):
        return "alan_adi"
    return "gecersiz"

def ozel_ip_mi(ip_adresi):
    parcalar = ip_adresi.split(".")
    if len(parcalar) != 4:
        return False
    birinci = int(parcalar[0])
    ikinci = int(parcalar[1])
    if birinci == 127 or birinci == 10:
        return True
    if birinci == 192 and ikinci == 168:
        return True
    if birinci == 172 and ikinci >= 16 and ikinci <= 31:
        return True
    return False

def capraz_dogrula(sonuc):
    try:
        if sonuc["tip"] == "ip":
            dogrulama = socket.gethostbyname_ex(sonuc["host_adi"])
            if sonuc["hedef"] in dogrulama[2]:
                sonuc["capraz_dogrulama"] = "Doğrulandı"
            else:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
        else:
            if len(sonuc["ip_listesi"]) == 0:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
                return
            ilk_ip = sonuc["ip_listesi"][0]
            try:
                ters_ad = socket.gethostbyaddr(ilk_ip)[0]
            except (socket.herror, socket.gaierror, socket.timeout):
                sonuc["capraz_dogrulama"] = "PTR Kaydı Yok"
                return
            dogrulama = socket.gethostbyname_ex(ters_ad)
            if ilk_ip in dogrulama[2]:
                sonuc["capraz_dogrulama"] = "Doğrulandı"
            else:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
    except (socket.gaierror, socket.herror, socket.timeout):
        sonuc["capraz_dogrulama"] = "Uyuşmazlık"

def hedefi_cozumle(hedef):
    hedef = hedef.strip()
    socket.setdefaulttimeout(zaman_asimi_sn)
    sonuc = {"hedef": hedef, "tip": girdi_tipini_belirle(hedef)}
    sonuc["durum"] = "basarisiz"
    sonuc["host_adi"] = ""
    sonuc["ip_listesi"] = []
    sonuc["bilgi"] = ""
    sonuc["sorgu_suresi_ms"] = 0.0
    sonuc["capraz_dogrulama"] = "Yok"
    if sonuc["tip"] == "gecersiz":
        sonuc["bilgi"] = "Geçersiz hedef: geçerli bir IPv4 adresi veya geçerli bir alan adı değil."
        return sonuc
    if sonuc["tip"] == "ip" and not ozel_ip_mi(hedef):
        sonuc["durum"] = "engellendi"
        sonuc["bilgi"] = "Adres özel laboratuvar ağ aralıklarında değil; ağa hiç paket gönderilmeden sorgu engellendi."
        return sonuc
    baslangic = datetime.now()
    try:
        if sonuc["tip"] == "ip":
            cozum = socket.gethostbyaddr(hedef)
            sonuc["bilgi"] = "Ters DNS çözümlemesi bulundu: " + cozum[0]
        else:
            cozum = socket.gethostbyname_ex(hedef)
            sonuc["bilgi"] = "İleri DNS çözümlemesi bulundu: " + ", ".join(cozum[2])
        sonuc["durum"] = "basarili"
        sonuc["host_adi"] = cozum[0]
        sonuc["ip_listesi"] = cozum[2]
    except (socket.gaierror, socket.herror):
        sonuc["bilgi"] = "DNS çözümlemesi başarısız: kayıt bulunamadı veya host hatası oluştu."
    except socket.timeout:
        sonuc["durum"] = "zaman_asimi"
        sonuc["bilgi"] = "DNS sorgusu zaman aşımına uğradı."
    sonuc["sorgu_suresi_ms"] = round((datetime.now() - baslangic).total_seconds() * 1000, 3)
    if sonuc["durum"] == "basarili":
        for ip_adresi in sonuc["ip_listesi"]:
            if not ozel_ip_mi(ip_adresi):
                sonuc["capraz_dogrulama"] = "Dış Ağ"
                return sonuc
        capraz_dogrula(sonuc)
    return sonuc

def bulgu_degerlendir(sonuc):
    durum = sonuc["durum"]
    capraz = sonuc["capraz_dogrulama"]
    if durum == "engellendi" or (durum == "basarili" and capraz == "Dış Ağ"):
        return "Critical", "İzole laboratuvar kapsamı dışında dış ağ IP adresi tespit edildi; hedef kapsamı kontrol edilmeli."
    if durum == "basarili" and capraz == "Uyuşmazlık":
        return "Critical", "İleri ve ters DNS kayıtları uyuşmuyor; olası DNS spoofing veya hatalı PTR yapılandırması incelenmeli."
    if durum == "basarisiz" and sonuc["tip"] == "gecersiz":
        return "High", "Geçersiz girdi formatı; hedefin IPv4 veya alan adı yazım formatı kontrol edilmeli."
    if durum == "basarisiz":
        return "High", "Ana DNS sorgusu kayıt bulamadı; hedefin yazım formatı, yerel DNS ve hosts kayıtları ile DNS sunucusu kontrol edilmeli."
    if durum == "zaman_asimi":
        return "High", "DNS sorgusu zaman aşımına uğradı; ağ erişimi ve DNS sunucusuna erişim kontrol edilmeli."
    if sonuc["sorgu_suresi_ms"] >= esik_sure_ms:
        return "Medium", "DNS yanıt süresi " + str(esik_sure_ms) + " ms eşik değerini aştı; DNS sunucu yükü veya ağ gecikmesi incelenmeli."
    if capraz == "PTR Kaydı Yok":
        return "Medium", "Alan adı çözümlendi ancak IP adresine ait ters DNS PTR kaydı eksik; envanter için PTR kaydı tanımlanmalı."
    return "Low", "DNS çözümlemesi tutarlı ve yanıt süresi eşik değerinin altında; rutin izlemeye devam edilmeli."

def kayit_uret(sonuc, severity, oneri):
    sorgu_tipi = {"ip": "Ters DNS (IP -> Hostname)", "alan_adi": "İleri DNS (Alan Adı -> IP)"}.get(sonuc["tip"], "Geçersiz Girdi")
    durum = {"basarili": "Başarılı", "engellendi": "Engellendi", "zaman_asimi": "Zaman Aşımı"}.get(sonuc["durum"], "Başarısız")
    capraz = "Uygulanmadı"
    if sonuc["capraz_dogrulama"] in ("Doğrulandı", "Uyuşmazlık", "PTR Kaydı Yok"):
        capraz = sonuc["capraz_dogrulama"]
    cozumlenen = "-"
    if sonuc["durum"] == "basarili" and sonuc["tip"] == "ip":
        cozumlenen = sonuc["host_adi"]
    if sonuc["durum"] == "basarili" and sonuc["tip"] == "alan_adi":
        cozumlenen = ", ".join(sonuc["ip_listesi"])
    kayit = {}
    kayit["zaman"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    kayit["hedef"] = sonuc["hedef"]
    kayit["sorgu_tipi"] = sorgu_tipi
    kayit["cozumlenen_deger"] = cozumlenen
    kayit["capraz_dogrulama"] = capraz
    kayit["sorgu_suresi_ms"] = sonuc["sorgu_suresi_ms"]
    kayit["esik_sure_ms"] = esik_sure_ms
    kayit["durum"] = durum
    kayit["severity"] = severity
    kayit["öneri"] = oneri
    return kayit

def gunluge_kaydet(yeni_kayitlar, dosya_adi):
    eski_kayitlar = []
    if os.path.exists(dosya_adi):
        try:
            with open(dosya_adi, "r", encoding="utf-8") as dosya:
                okunan = json.load(dosya)
            if type(okunan) == dict:
                eski_kayitlar = okunan.get("kayitlar", [])
                if type(eski_kayitlar) != list:
                    eski_kayitlar = []
        except (json.JSONDecodeError, OSError):
            eski_kayitlar = []
    kayitlar = eski_kayitlar + yeni_kayitlar
    ozet = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for kayit in kayitlar:
        if kayit.get("severity") in ozet:
            ozet[kayit["severity"]] += 1
    veri = {}
    veri["proje_konusu"] = "4 - Hostname/DNS Çözümleyici"
    veri["ogrenci_no"] = ogrenci_no
    veri["esik_sure_ms"] = esik_sure_ms
    veri["son_guncelleme"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    veri["toplam_kayit"] = len(kayitlar)
    veri["severity_ozeti"] = ozet
    veri["kayitlar"] = kayitlar
    with open(dosya_adi, "w", encoding="utf-8") as dosya:
        json.dump(veri, dosya, ensure_ascii=False, indent=4)

def hedefleri_al():
    hedefler = []
    if len(sys.argv) > 1:
        for arg in sys.argv[1:]:
            parcalar = arg.split(",")
            for parca in parcalar:
                temiz_parca = parca.strip()
                if temiz_parca != "":
                    hedefler.append(temiz_parca)
        return hedefler
    ham_girdi = input("Çözümlenecek IP adresini veya alan adını girin (birden fazla hedefi virgül veya boşlukla ayırın): ")
    parcalar = ham_girdi.replace(",", " ").split()
    for parca in parcalar:
        hedefler.append(parca)
    return hedefler

def ana_program():
    print("=" * 60)
    print("Hostname ve DNS Çözümleyici | Öğrenci No:", ogrenci_no, "| Eşik:", esik_sure_ms, "ms | Zaman Aşımı:", zaman_asimi_sn, "sn")
    print("=" * 60)
    hedefler = hedefleri_al()
    if len(hedefler) == 0:
        print("Hiç hedef girilmedi, program sonlanıyor.")
        return
    yeni_kayitlar = []
    for hedef in hedefler:
        sonuc = hedefi_cozumle(hedef)
        severity, oneri = bulgu_degerlendir(sonuc)
        kayit = kayit_uret(sonuc, severity, oneri)
        yeni_kayitlar.append(kayit)
        print("-" * 60)
        print("Hedef:", kayit["hedef"], "| Çözümlenen Değer:", kayit["cozumlenen_deger"])
        print("Sorgu Süresi (ms):", kayit["sorgu_suresi_ms"], "| Severity:", kayit["severity"])
        print("Öneri:", oneri)
        print("Bilgi:", sonuc["bilgi"])
    gunluge_kaydet(yeni_kayitlar, gunluk_dosyasi)
    print("-" * 60)
    print("İşlem tamamlandı:", str(len(yeni_kayitlar)), "yeni kayıt", gunluk_dosyasi, "dosyasına eklendi.")

if __name__ == "__main__":
    ana_program()
