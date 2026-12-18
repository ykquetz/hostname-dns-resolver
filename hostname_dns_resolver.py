import re
import socket
import sys
from datetime import datetime

ogrenci_no = "250401013"
zaman_asimi_sn = 3.0
esik_sure_ms = int(ogrenci_no[-2:])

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
    birinci_oktet = int(parcalar[0])
    ikinci_oktet = int(parcalar[1])
    if birinci_oktet == 127:
        return True
    if birinci_oktet == 10:
        return True
    if birinci_oktet == 192 and ikinci_oktet == 168:
        return True
    if birinci_oktet == 172 and ikinci_oktet >= 16 and ikinci_oktet <= 31:
        return True
    return False


def hedefi_cozumle(hedef):
    socket.setdefaulttimeout(zaman_asimi_sn)
    sonuc = {"hedef": "", "tip": "", "durum": "", "host_adi": "", "ip_listesi": [], "bilgi": "", "sorgu_suresi_ms": 0.0, "capraz_dogrulama": ""}
    sonuc["hedef"] = hedef
    tip = girdi_tipini_belirle(hedef)
    sonuc["tip"] = tip
    if tip == "gecersiz":
        sonuc["durum"] = "basarisiz"
        sonuc["capraz_dogrulama"] = "Yok"
        sonuc["bilgi"] = "Geçersiz hedef: geçerli bir IPv4 adresi veya geçerli bir alan adı değil."
        return sonuc
    if tip == "ip":
        if not ozel_ip_mi(hedef):
            sonuc["durum"] = "engellendi"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "Adres özel laboratuvar ağ aralıklarında değil; ağa hiç paket gönderilmeden sorgu engellendi."
            return sonuc
        baslangic = datetime.now()
        try:
            ters_sonuc = socket.gethostbyaddr(hedef)
            sonuc["durum"] = "basarili"
            sonuc["host_adi"] = ters_sonuc[0]
            sonuc["ip_listesi"] = ters_sonuc[2]
            sonuc["bilgi"] = "Ters DNS çözümlemesi bulundu: " + ters_sonuc[0]
        except socket.gaierror:
            sonuc["durum"] = "basarisiz"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "Ters DNS çözümlemesi başarısız: bu adrese ait kayıt bulunamadı."
        except socket.herror:
            sonuc["durum"] = "basarisiz"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "Ters DNS sunucusunda host hatası oluştu."
        except socket.timeout:
            sonuc["durum"] = "zaman_asimi"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "Ters DNS sorgusu zaman aşımına uğradı."
        bitis = datetime.now()
        sure_ms = round((bitis - baslangic).total_seconds() * 1000, 3)
        sonuc["sorgu_suresi_ms"] = sure_ms
        if sonuc["durum"] == "basarili":
            sonuc["capraz_dogrulama"] = "Uyuşmazlık"
            try:
                ileri_kontrol = socket.gethostbyname_ex(sonuc["host_adi"])
                if hedef in ileri_kontrol[2]:
                    sonuc["capraz_dogrulama"] = "Doğrulandı"
            except socket.gaierror:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
            except socket.herror:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
            except socket.timeout:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
        return sonuc
    if tip == "alan_adi":
        baslangic = datetime.now()
        try:
            ileri_sonuc = socket.gethostbyname_ex(hedef)
            sonuc["durum"] = "basarili"
            sonuc["host_adi"] = ileri_sonuc[0]
            sonuc["ip_listesi"] = ileri_sonuc[2]
            sonuc["bilgi"] = "İleri DNS çözümlemesi bulundu: " + ", ".join(ileri_sonuc[2])
        except socket.gaierror:
            sonuc["durum"] = "basarisiz"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "İleri DNS çözümlemesi başarısız: alan adı çözümlenemedi."
        except socket.herror:
            sonuc["durum"] = "basarisiz"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "DNS sunucusunda host hatası oluştu."
        except socket.timeout:
            sonuc["durum"] = "zaman_asimi"
            sonuc["capraz_dogrulama"] = "Yok"
            sonuc["bilgi"] = "DNS sorgusu zaman aşımına uğradı."
        bitis = datetime.now()
        sure_ms = round((bitis - baslangic).total_seconds() * 1000, 3)
        sonuc["sorgu_suresi_ms"] = sure_ms
        if sonuc["durum"] == "basarili":
            dis_ag_mi = False
            for ip_adresi in sonuc["ip_listesi"]:
                if not ozel_ip_mi(ip_adresi):
                    dis_ag_mi = True
            if dis_ag_mi:
                sonuc["capraz_dogrulama"] = "Dış Ağ"
            elif len(sonuc["ip_listesi"]) == 0:
                sonuc["capraz_dogrulama"] = "Uyuşmazlık"
            else:
                ilk_ip = sonuc["ip_listesi"][0]
                ters_hostname = ""
                ters_hata_var = False
                ters_ip_kontrol_baslangic = datetime.now()
                try:
                    ters_ip_sonuc = socket.gethostbyaddr(ilk_ip)
                    ters_hostname = ters_ip_sonuc[0]
                except socket.herror:
                    ters_hata_var = True
                except socket.gaierror:
                    ters_hata_var = True
                except socket.timeout:
                    ters_hata_var = True
                ters_ip_kontrol_bitis = datetime.now()
                ters_ip_kontrol_suresi = round((ters_ip_kontrol_bitis - ters_ip_kontrol_baslangic).total_seconds() * 1000, 3)
                sonuc["sorgu_suresi_ms"] = round(sonuc["sorgu_suresi_ms"] + ters_ip_kontrol_suresi, 3)
                if ters_hata_var:
                    sonuc["capraz_dogrulama"] = "PTR Kaydı Yok"
                else:
                    sonuc["capraz_dogrulama"] = "Uyuşmazlık"
                    try:
                        dogrulama_sonuc = socket.gethostbyname_ex(ters_hostname)
                        if ilk_ip in dogrulama_sonuc[2]:
                            sonuc["capraz_dogrulama"] = "Doğrulandı"
                    except socket.gaierror:
                        sonuc["capraz_dogrulama"] = "Uyuşmazlık"
                    except socket.herror:
                        sonuc["capraz_dogrulama"] = "Uyuşmazlık"
                    except socket.timeout:
                        sonuc["capraz_dogrulama"] = "Uyuşmazlık"
    return sonuc


def bulgu_degerlendir(sonuc, esik_deger):
    tip = sonuc["tip"]
    durum = sonuc["durum"]
    capraz = sonuc["capraz_dogrulama"]
    sure_ms = sonuc["sorgu_suresi_ms"]
    if tip == "ip" and durum == "engellendi":
        return "Critical", "İzole laboratuvar kapsamı dışında dış ağ IP adresi tespit edildi; hedef kapsamı kontrol edilmeli."
    if durum == "basarili" and capraz == "Dış Ağ":
        return "Critical", "İzole laboratuvar kapsamı dışında dış ağ IP adresi tespit edildi; hedef kapsamı kontrol edilmeli."
    if durum == "basarili" and capraz == "Uyuşmazlık":
        return "Critical", "İleri ve ters DNS kayıtları uyuşmuyor; olası DNS spoofing veya hatalı PTR yapılandırması incelenmeli."
    if durum == "basarisiz":
        if tip == "gecersiz":
            return "High", "Geçersiz girdi formatı; hedefin IPv4 veya alan adı yazım formatı kontrol edilmeli."
        return "High", "Ana DNS sorgusu kayıt bulamadı; hedefin yazım formatı, yerel DNS ve /etc/hosts kayıtları ile DNS sunucusu yapılandırması kontrol edilmeli."
    if durum == "zaman_asimi":
        return "High", "DNS sorgusu zaman aşımına uğradı; ağ erişimi, hedefe ulaşılabilirlik ve DNS sunucusuna erişim kontrol edilmeli."
    if durum == "basarili":
        if sure_ms >= esik_deger:
            return "Medium", "DNS yanıt süresi " + str(esik_deger) + " ms eşik değerini aştı; yerel DNS sunucu yükü veya ağ gecikmesi incelenmeli."
        if capraz == "PTR Kaydı Yok":
            return "Medium", "Alan adı çözümlendi ancak IP adresine ait ters DNS PTR kaydı eksik; envanter doğruluğu için PTR kaydı tanımlanmalı."
        if capraz == "Doğrulandı":
            return "Low", "DNS çözümlemesi tutarlı ve yanıt süresi eşik değerinin altında; rutin izlemeye devam edilmeli."
    return "Medium", "Bulgunun kesin sınıflandırması için ilave kontrol önerilir."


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
    print("Hostname & DNS Çözümleyici")
    print("Öğrenci No:", ogrenci_no)
    print("Zaman Aşımı:", str(zaman_asimi_sn) + " saniye")
    print("Süre Eşiği:", str(esik_sure_ms) + " ms")
    print("=" * 60)
    hedefler = hedefleri_al()
    if len(hedefler) == 0:
        print("Hiç hedef girilmedi, program sonlanıyor.")
        return
    for hedef in hedefler:
        sonuc = hedefi_cozumle(hedef)
        severity, oneri = bulgu_degerlendir(sonuc, esik_sure_ms)
        print("-" * 60)
        print("Hedef:", sonuc["hedef"])
        print("Sorgu Tipi:", sonuc["tip"])
        if sonuc["host_adi"] != "":
            print("Çözümlenen Değer:", sonuc["host_adi"])
        if len(sonuc["ip_listesi"]) > 0:
            print("Bulunan IP Listesi:", ", ".join(sonuc["ip_listesi"]))
        print("Sorgu Süresi (ms):", str(sonuc["sorgu_suresi_ms"]))
        print("Çapraz Doğrulama:", sonuc["capraz_dogrulama"])
        print("Severity:", severity)
        print("Öneri:", oneri)
        print("Bilgi:", sonuc["bilgi"])
    print("-" * 60)
    print("İşlem tamamlandı.")


ana_program()
