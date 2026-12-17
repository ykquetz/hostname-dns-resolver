import re
import socket
import sys

ogrenci_no = "250401013"
zaman_asimi_sn = 3.0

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
    sonuc = {"hedef": hedef, "tip": "", "durum": "", "host_adi": "", "ip_listesi": [], "bilgi": ""}
    tip = girdi_tipini_belirle(hedef)
    sonuc["tip"] = tip
    if tip == "gecersiz":
        sonuc["durum"] = "basarisiz"
        sonuc["bilgi"] = "Geçersiz hedef: geçerli bir IPv4 adresi veya geçerli bir alan adı değil."
        return sonuc
    if tip == "ip":
        if not ozel_ip_mi(hedef):
            sonuc["durum"] = "engellendi"
            sonuc["bilgi"] = "Adres özel laboratuvar ağ aralıklarında değil; ağa hiç paket gönderilmeden sorgu engellendi."
            return sonuc
        try:
            ters_sonuc = socket.gethostbyaddr(hedef)
            sonuc["durum"] = "basarili"
            sonuc["host_adi"] = ters_sonuc[0]
            sonuc["ip_listesi"] = ters_sonuc[2]
            sonuc["bilgi"] = "Ters DNS çözümlemesi bulundu: " + ters_sonuc[0]
        except socket.gaierror:
            sonuc["durum"] = "basarisiz"
            sonuc["bilgi"] = "Ters DNS çözümlemesi başarısız: bu adrese ait kayıt bulunamadı."
        except socket.herror:
            sonuc["durum"] = "basarisiz"
            sonuc["bilgi"] = "Ters DNS sunucusunda host hatası oluştu."
        except socket.timeout:
            sonuc["durum"] = "zaman_asimi"
            sonuc["bilgi"] = "Ters DNS sorgusu zaman aşımına uğradı."
        return sonuc
    if tip == "alan_adi":
        try:
            ileri_sonuc = socket.gethostbyname_ex(hedef)
            sonuc["durum"] = "basarili"
            sonuc["host_adi"] = ileri_sonuc[0]
            sonuc["ip_listesi"] = ileri_sonuc[2]
            sonuc["bilgi"] = "İleri DNS çözümlemesi bulundu: " + ", ".join(ileri_sonuc[2])
        except socket.gaierror:
            sonuc["durum"] = "basarisiz"
            sonuc["bilgi"] = "İleri DNS çözümlemesi başarısız: alan adı çözümlenemedi."
        except socket.herror:
            sonuc["durum"] = "basarisiz"
            sonuc["bilgi"] = "DNS sunucusunda host hatası oluştu."
        except socket.timeout:
            sonuc["durum"] = "zaman_asimi"
            sonuc["bilgi"] = "DNS sorgusu zaman aşımına uğradı."
    return sonuc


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
    print("Hostname / DNS Çözümleyici")
    print("Öğrenci No: " + ogrenci_no)
    print("Zaman Aşımı: " + str(zaman_asimi_sn) + " saniye")
    print("=" * 60)
    hedefler = hedefleri_al()
    if len(hedefler) == 0:
        print("Hiç hedef girilmedi, program sonlanıyor.")
        return
    for hedef in hedefler:
        sonuc = hedefi_cozumle(hedef)
        print("-" * 60)
        print("Hedef: " + sonuc["hedef"])
        print("Girdi Tipi: " + sonuc["tip"])
        print("Durum: " + sonuc["durum"])
        if sonuc["host_adi"] != "":
            print("Bulunan Hostname: " + sonuc["host_adi"])
        if len(sonuc["ip_listesi"]) > 0:
            print("Bulunan IP Listesi: " + ", ".join(sonuc["ip_listesi"]))
        print("Bilgi: " + sonuc["bilgi"])
    print("-" * 60)
    print("İşlem tamamlandı.")


ana_program()
