# Hostname / DNS Çözümleyici

[English](README.md)

Girilen IP adresinin hostname'ini ve girilen alan adının IP adreslerini `socket` ile çözen, sorgu süresini ölçen, sonucu ileri-ters DNS çapraz doğrulamasıyla (FCrDNS) kontrol eden ve her bulguyu severity seviyesi ve öneriyle birlikte JSON günlüğüne ekleyen bir Python 3 aracı.

Bireysel dönem sonu projesi olarak geliştirilmiştir (Konu 4 – Hostname/DNS Çözümleyici). **Yalnızca izole lab ortamında** (VirtualBox Host-Only ağında Kali Linux / Metasploitable) çalıştırılmak üzere tasarlanmıştır.

## Özellikler

- IPv4 adresi ve alan adı / yerel hostname girdi doğrulaması
- Hatalı IP'leri reddeder (255'i aşan oktetler, `010.0.0.1` gibi başında sıfır olanlar)
- Özel lab aralıkları (`127.x`, `10.x`, `172.16–31.x`, `192.168.x`) dışındaki IP adreslerine ters sorguyu, ağa hiç paket göndermeden engeller
- 3 saniye zaman aşımıyla ileri DNS (alan adı → IP) ve ters DNS (IP → hostname)
- Milisaniye cinsinden sorgu süresi; eşik değeri (13 ms) öğrenci numarasının son iki hanesinden türetilir
- FCrDNS çapraz doğrulama: `Doğrulandı`, `Uyuşmazlık`, `PTR Kaydı Yok`
- Her bulgu için `Low`, `Medium`, `High`, `Critical` severity seviyesi ve öneri
- Sonuçları `dns_gunlugu.json` dosyasına ekler, severity özeti tutar, bozuk günlük dosyasında çökmeden devam eder

## Gereksinimler

Yalnızca Python 3 standart kütüphanesi: `re`, `os`, `json`, `socket`, `sys`, `datetime`.

## Kullanım

```bash
python3 hostname_dns_resolver.py
```

Program bir veya birden fazla hedef ister; hedefler virgül veya boşlukla ayrılır.

Hedefler argüman olarak da verilebilir:

```bash
python3 hostname_dns_resolver.py 127.0.0.1,localhost,192.168.56.101,metasploitable.lab
```

## Severity kuralları

| Severity | Ne zaman |
|---|---|
| Critical | Hedef veya çözümlenen IP izole lab kapsamı dışında, ya da ileri ve ters kayıtlar uyuşmuyor |
| High | Geçersiz girdi, DNS kaydı bulunamadı veya sorgu zaman aşımına uğradı |
| Medium | Sorgu süresi 13 ms eşiğine eşit veya üstünde, ya da IP'nin PTR kaydı yok |
| Low | Çözümleme tutarlı ve eşikten hızlı |

## Günlük dosyası

Her çalıştırma kayıtlarını çalışma klasöründeki `dns_gunlugu.json` dosyasına ekler. Her kayıtta zaman, hedef, sorgu tipi, çözümlenen değer, çapraz doğrulama sonucu, sorgu süresi, eşik değeri, durum, severity ve öneri bulunur.

## Sürüm geçmişi

Araç dört aşamada geliştirildi ve her aşama ayrı bir commit olarak yüklendi:

1. Girdi doğrulama ve socket ile temel DNS çözümleme
2. Sorgu süresi ölçümü, FCrDNS çapraz doğrulama ve severity analizi
3. Eklemeli JSON günlüğü ve raporlama
4. PTR ve ileri sorgu hatalarının ayrılması, daha sıkı girdi doğrulaması

## Yasal uyarı

Bu aracı yalnızca size ait veya test yetkiniz olan sistemlerde kullanın. Dış sistemlerde izinsiz test yasaktır (TCK 243/244).
