<?php
require_once 'auth.php';

// Filter tanggal (default hari ini)
$tanggal = isset($_GET['tanggal']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $_GET['tanggal']) 
    ? $_GET['tanggal'] 
    : date('Y-m-d');

$data_operasi = array();
$can_view_all_ok = ($is_super_admin || $is_dokter_anestesi);

$base_select = "SELECT 
    bo.no_rawat,
    bo.kode_paket,
    COALESCE(po.nm_perawatan, bo.kode_paket) as nm_perawatan,
    bo.tanggal,
    bo.jam_mulai,
    bo.jam_selesai,
    bo.status,
    bo.kd_dokter,
    dok.nm_dokter,
    rp.no_rkm_medis,
    p.nm_pasien,
    pj.png_jawab,
    COALESCE(ro.nm_ruang_ok, bo.kd_ruang_ok, '-') as nm_ruang_ok,
    (SELECT ppa.kd_dokter FROM penilaian_pre_anestesi ppa WHERE ppa.no_rawat = bo.no_rawat ORDER BY ppa.tanggal DESC LIMIT 1) as kd_dokter_ppa,
    (SELECT d1.nm_dokter FROM penilaian_pre_anestesi ppa INNER JOIN dokter d1 ON ppa.kd_dokter = d1.kd_dokter WHERE ppa.no_rawat = bo.no_rawat ORDER BY ppa.tanggal DESC LIMIT 1) as nm_dokter_ppa,
    (SELECT km.kd_dokter_dikonsuli FROM konsultasi_medik km INNER JOIN dokter d2 ON km.kd_dokter_dikonsuli = d2.kd_dokter WHERE km.no_rawat = bo.no_rawat AND d2.kd_sps = 'ANE' ORDER BY km.tanggal DESC LIMIT 1) as kd_dokter_konsul_ane,
    (SELECT d2.nm_dokter FROM konsultasi_medik km INNER JOIN dokter d2 ON km.kd_dokter_dikonsuli = d2.kd_dokter WHERE km.no_rawat = bo.no_rawat AND d2.kd_sps = 'ANE' ORDER BY km.tanggal DESC LIMIT 1) as nm_dokter_konsul_ane,
    (SELECT op.dokter_anestesi FROM operasi op WHERE op.no_rawat = bo.no_rawat AND op.dokter_anestesi IS NOT NULL AND op.dokter_anestesi != '' AND op.dokter_anestesi != '-' ORDER BY op.tgl_operasi DESC LIMIT 1) as kd_dokter_op_ane,
    (SELECT d3.nm_dokter FROM operasi op INNER JOIN dokter d3 ON op.dokter_anestesi = d3.kd_dokter WHERE op.no_rawat = bo.no_rawat AND op.dokter_anestesi IS NOT NULL AND op.dokter_anestesi != '' AND op.dokter_anestesi != '-' ORDER BY op.tgl_operasi DESC LIMIT 1) as nm_dokter_op_ane,
    (SELECT COUNT(*) FROM periksa_lab pl WHERE pl.no_rawat = bo.no_rawat) as jml_lab
FROM booking_operasi bo
INNER JOIN reg_periksa rp ON bo.no_rawat = rp.no_rawat
INNER JOIN pasien p ON rp.no_rkm_medis = p.no_rkm_medis
INNER JOIN penjab pj ON rp.kd_pj = pj.kd_pj
INNER JOIN dokter dok ON bo.kd_dokter = dok.kd_dokter
LEFT JOIN paket_operasi po ON bo.kode_paket = po.kode_paket
LEFT JOIN ruang_ok ro ON bo.kd_ruang_ok = ro.kd_ruang_ok";

if ($can_view_all_ok) {
    $query = $base_select . "
    WHERE bo.tanggal = ?
    ORDER BY bo.jam_mulai ASC";

    $stmt = mysqli_prepare($koneksi, $query);
    if ($stmt) {
        mysqli_stmt_bind_param($stmt, "s", $tanggal);
        mysqli_stmt_execute($stmt);
        $res = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($res)) {
            $data_operasi[] = $row;
        }
        mysqli_stmt_close($stmt);
    }
} else if ($kd_dokter) {
    $query = $base_select . "
    WHERE bo.tanggal = ?
      AND bo.kd_dokter = ?
    ORDER BY bo.jam_mulai ASC";

    $stmt = mysqli_prepare($koneksi, $query);
    if ($stmt) {
        mysqli_stmt_bind_param($stmt, "ss", $tanggal, $kd_dokter);
        mysqli_stmt_execute($stmt);
        $res = mysqli_stmt_get_result($stmt);
        while ($row = mysqli_fetch_assoc($res)) {
            $data_operasi[] = $row;
        }
        mysqli_stmt_close($stmt);
    }
}

// Statistik & pengayaan informasi anestesi + ruang OK
$total_ok = count($data_operasi);
$menunggu_ok = 0;
$proses_ok = 0;
$selesai_ok = 0;
$total_terkait_saya = 0;
$total_belum_ppa = 0;
$daftar_ruang_ok = array();

foreach ($data_operasi as $idx => $op) {
    $st = strtolower($op['status']);
    if (strpos($st, 'selesai') !== false) {
        $selesai_ok++;
    } else if (strpos($st, 'proses') !== false) {
        $proses_ok++;
    } else {
        $menunggu_ok++;
    }

    // Kumpulkan daftar ruang OK unik untuk filter
    $ruang_nm = trim($op['nm_ruang_ok'] ?? '-');
    if ($ruang_nm !== '' && $ruang_nm !== '-') {
        $daftar_ruang_ok[$ruang_nm] = true;
    }

    // Tentukan status & dokter anestesi berdasarkan prioritas: Operasi > Pre-Anestesi > Konsul Anestesi
    $ane_kode = '';
    $ane_nama = '';
    $ane_sumber = 'belum';
    $ane_label = 'Belum Pre-Anestesi';

    if (!empty($op['kd_dokter_op_ane'])) {
        $ane_kode = $op['kd_dokter_op_ane'];
        $ane_nama = $op['nm_dokter_op_ane'] ?: $op['kd_dokter_op_ane'];
        $ane_sumber = 'operasi';
        $ane_label = 'Anestesi OK';
    } elseif (!empty($op['kd_dokter_ppa'])) {
        $ane_kode = $op['kd_dokter_ppa'];
        $ane_nama = $op['nm_dokter_ppa'] ?: $op['kd_dokter_ppa'];
        $ane_sumber = 'ppa';
        $ane_label = 'Pre-Anestesi';
    } elseif (!empty($op['kd_dokter_konsul_ane'])) {
        $ane_kode = $op['kd_dokter_konsul_ane'];
        $ane_nama = $op['nm_dokter_konsul_ane'] ?: $op['kd_dokter_konsul_ane'];
        $ane_sumber = 'konsul';
        $ane_label = 'Konsul Anestesi';
    }

    $sudah_ppa = !empty($op['kd_dokter_ppa']) || !empty($op['kd_dokter_op_ane']);
    if (!$sudah_ppa) {
        $total_belum_ppa++;
    }

    $terkait_saya = false;
    if ($is_dokter_anestesi && !empty($kd_dokter)) {
        if (
            ($op['kd_dokter_op_ane'] ?? '') === $kd_dokter ||
            ($op['kd_dokter_ppa'] ?? '') === $kd_dokter ||
            ($op['kd_dokter_konsul_ane'] ?? '') === $kd_dokter
        ) {
            $terkait_saya = true;
            $total_terkait_saya++;
        }
    }

    $data_operasi[$idx]['ane_kode'] = $ane_kode;
    $data_operasi[$idx]['ane_nama'] = $ane_nama;
    $data_operasi[$idx]['ane_sumber'] = $ane_sumber;
    $data_operasi[$idx]['ane_label'] = $ane_label;
    $data_operasi[$idx]['sudah_ppa'] = $sudah_ppa ? 1 : 0;
    $data_operasi[$idx]['terkait_saya'] = $terkait_saya ? 1 : 0;
}
ksort($daftar_ruang_ok);
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>Jadwal Operasi - <?php echo htmlspecialchars($nama_instansi); ?></title>
    <style>
        :root {
            --primary: #8b5cf6;
            --primary-dark: #7c3aed;
            --primary-light: #ede9fe;
            --success: #16a34a;
            --warning: #ea580c;
            --info: #0284c7;
            --dark: #1e293b;
            --gray: #64748b;
            --card-border: #e2e8f0;
            --shadow-sm: 0 1px 3px rgba(0,0,0,0.08);
            --radius: 12px;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            -webkit-tap-highlight-color: transparent;
        }

        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            background-color: #f1f5f9;
            color: var(--dark);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            line-height: 1.5;
        }

        .top-navbar {
            background: linear-gradient(135deg, #7c3aed 0%, #6d28d9 100%);
            color: white;
            padding: 12px 16px;
            position: sticky;
            top: 0;
            z-index: 100;
            box-shadow: 0 2px 8px rgba(0,0,0,0.15);
        }

        .navbar-content {
            max-width: 1100px;
            margin: 0 auto;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .nav-left {
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .btn-back {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            background: rgba(255,255,255,0.2);
            color: white;
            text-decoration: none;
            padding: 8px 12px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 500;
            transition: background 0.2s;
        }
        .btn-back:hover, .btn-back:active {
            background: rgba(255,255,255,0.35);
        }

        .header-title-box h1 {
            font-size: 17px;
            font-weight: 700;
            margin: 0;
            white-space: nowrap;
        }
        .header-title-box p {
            font-size: 11px;
            opacity: 0.9;
            margin: 0;
        }

        .main-container {
            max-width: 1100px;
            width: 100%;
            margin: 0 auto;
            padding: 16px;
            flex: 1;
        }

        .meta-card {
            background: white;
            border-radius: var(--radius);
            padding: 14px 18px;
            margin-bottom: 16px;
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--card-border);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .meta-doctor strong {
            color: var(--primary-dark);
            font-size: 15px;
        }

        .date-picker-form {
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .date-input {
            padding: 6px 10px;
            border-radius: 6px;
            border: 1px solid #cbd5e1;
            font-size: 13px;
        }
        .btn-filter-date {
            background: var(--primary);
            color: white;
            border: none;
            padding: 7px 12px;
            border-radius: 6px;
            font-size: 13px;
            cursor: pointer;
            font-weight: 600;
        }

        /* Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin-bottom: 16px;
        }

        .stat-card {
            background: white;
            border-radius: var(--radius);
            padding: 12px;
            text-align: center;
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--card-border);
            cursor: pointer;
            transition: transform 0.15s, border-color 0.15s;
        }
        .stat-card:active {
            transform: scale(0.98);
        }
        .stat-card.active {
            border-color: var(--primary);
            box-shadow: 0 0 0 2px var(--primary-light);
        }

        .stat-num {
            font-size: 22px;
            font-weight: 800;
            line-height: 1.1;
        }
        .stat-label {
            font-size: 11px;
            font-weight: 600;
            margin-top: 4px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }

        .stat-total .stat-num { color: #7c3aed; }
        .stat-total .stat-label { color: #6d28d9; }

        .stat-menunggu .stat-num { color: #d97706; }
        .stat-menunggu .stat-label { color: #b45309; }

        .stat-proses .stat-num { color: #2563eb; }
        .stat-proses .stat-label { color: #1d4ed8; }

        .stat-selesai .stat-num { color: #16a34a; }
        .stat-selesai .stat-label { color: #15803d; }

        /* Toolbar */
        .toolbar {
            background: white;
            border-radius: var(--radius);
            padding: 12px;
            margin-bottom: 16px;
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--card-border);
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            align-items: center;
        }

        .search-box {
            flex: 1;
            min-width: 200px;
        }

        .search-input {
            width: 100%;
            padding: 10px 14px;
            border-radius: 8px;
            border: 1px solid #cbd5e1;
            font-size: 14px;
            outline: none;
        }
        .search-input:focus {
            border-color: var(--primary);
        }

        .view-toggle {
            display: flex;
            background: #f1f5f9;
            padding: 3px;
            border-radius: 8px;
            gap: 2px;
        }

        /* Scope Filter Pills (Anestesi) & Ruang OK Filter */
        .anestesi-filter-bar {
            background: white;
            border-radius: var(--radius);
            padding: 10px 14px;
            margin-bottom: 14px;
            box-shadow: var(--shadow-sm);
            border: 1px solid #c7d2fe;
            background: linear-gradient(135deg, #f5f3ff 0%, #ffffff 100%);
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }
        .scope-pills {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
        }
        .scope-pill {
            border: 1px solid #cbd5e1;
            background: white;
            color: #475569;
            padding: 6px 12px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.15s;
            display: inline-flex;
            align-items: center;
            gap: 5px;
        }
        .scope-pill:hover {
            border-color: var(--primary);
            color: var(--primary-dark);
        }
        .scope-pill.active {
            background: var(--primary-dark);
            color: white;
            border-color: var(--primary-dark);
            box-shadow: 0 2px 6px rgba(124, 58, 237, 0.25);
        }
        .scope-pill .pill-num {
            background: rgba(15, 23, 42, 0.08);
            padding: 1px 6px;
            border-radius: 999px;
            font-size: 11px;
        }
        .scope-pill.active .pill-num {
            background: rgba(255, 255, 255, 0.25);
        }
        .select-ruang-ok {
            padding: 8px 12px;
            border-radius: 8px;
            border: 1px solid #cbd5e1;
            font-size: 13px;
            font-weight: 600;
            color: #334155;
            background: white;
            outline: none;
            cursor: pointer;
        }
        .select-ruang-ok:focus {
            border-color: var(--primary);
        }

        /* Anesthesia Status Badges */
        .ane-badge {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            padding: 3px 8px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
            line-height: 1.3;
        }
        .ane-badge.operasi, .ane-badge.ppa {
            background: #dcfce7;
            color: #166534;
            border: 1px solid #bbf7d0;
        }
        .ane-badge.konsul {
            background: #e0f2fe;
            color: #0369a1;
            border: 1px solid #bae6fd;
        }
        .ane-badge.belum {
            background: #fef3c7;
            color: #92400e;
            border: 1px solid #fde68a;
        }
        .ane-badge.mine-tag {
            box-shadow: 0 0 0 1.5px #7c3aed;
        }
        .ane-sub-name {
            display: block;
            font-size: 11px;
            color: #334155;
            font-weight: 600;
            margin-top: 2px;
        }

        /* Lab Button & Modal */
        .btn-lab-check {
            padding: 6px 10px;
            border-radius: 6px;
            font-size: 12px;
            font-weight: 700;
            border: 1px solid #bae6fd;
            background: #e0f2fe;
            color: #0369a1;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            gap: 4px;
            white-space: nowrap;
            transition: all 0.15s;
        }
        .btn-lab-check:hover {
            background: #0284c7;
            color: white;
            border-color: #0284c7;
        }
        .btn-lab-check.no-lab {
            background: #f1f5f9;
            color: #64748b;
            border-color: #cbd5e1;
        }
        .btn-lab-check.no-lab:hover {
            background: #e2e8f0;
            color: #334155;
        }
        .lab-count-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 18px;
            height: 18px;
            padding: 0 5px;
            border-radius: 999px;
            font-size: 10px;
            font-weight: 800;
            background: rgba(2, 132, 199, 0.15);
            color: inherit;
        }
        .btn-lab-check:hover .lab-count-pill {
            background: rgba(255, 255, 255, 0.25);
        }
        .card-footer-actions {
            margin-top: 10px;
            padding-top: 10px;
            border-top: 1px dashed #e2e8f0;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            flex-wrap: wrap;
        }

        .modal {
            display: none;
            position: fixed;
            z-index: 1100;
            left: 0;
            top: 0;
            width: 100%;
            height: 100%;
            overflow-y: auto;
            background-color: rgba(15, 23, 42, 0.65);
            backdrop-filter: blur(4px);
            padding: 12px;
        }
        .modal-content {
            background-color: #ffffff;
            margin: 20px auto;
            padding: 24px;
            width: 100%;
            max-width: 920px;
            border-radius: 16px;
            box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.2);
            position: relative;
            animation: modalFadeIn 0.2s ease-out;
        }
        @keyframes modalFadeIn {
            from { opacity: 0; transform: translateY(-14px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .modal-close {
            position: absolute;
            top: 18px;
            right: 18px;
            width: 32px;
            height: 32px;
            background: #f1f5f9;
            color: #64748b;
            border: none;
            border-radius: 50%;
            font-size: 20px;
            font-weight: 700;
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
        }
        .modal-close:hover {
            background: #fee2e2;
            color: #ef4444;
        }
        .lab-modal-title {
            font-size: 18px;
            font-weight: 800;
            color: #0284c7;
            margin-bottom: 4px;
        }
        .patient-summary-box {
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 10px;
            padding: 12px 14px;
            margin: 12px 0 14px;
            font-size: 13px;
            display: flex;
            flex-wrap: wrap;
            gap: 8px 20px;
            align-items: center;
        }
        .lab-toolbar {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 14px;
        }
        .lab-search-wrap {
            flex: 1;
            min-width: 200px;
            position: relative;
        }
        .lab-search-wrap input {
            width: 100%;
            padding: 8px 12px 8px 34px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            font-size: 13px;
            outline: none;
        }
        .lab-search-wrap input:focus {
            border-color: #0284c7;
            box-shadow: 0 0 0 3px rgba(2, 132, 199, 0.15);
        }
        .lab-search-wrap svg {
            position: absolute;
            left: 10px;
            top: 50%;
            transform: translateY(-50%);
            color: #94a3b8;
        }
        .btn-refresh-lab {
            padding: 8px 12px;
            border-radius: 8px;
            border: 1px solid #cbd5e1;
            background: #f8fafc;
            color: #334155;
            font-size: 12px;
            font-weight: 700;
            cursor: pointer;
        }
        .btn-refresh-lab:hover {
            background: #e2e8f0;
        }
        .lab-summary-strip {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 14px;
            font-size: 12px;
        }
        .lab-summary-chip {
            background: #f0f9ff;
            border: 1px solid #bae6fd;
            color: #0369a1;
            padding: 4px 10px;
            border-radius: 999px;
            font-weight: 700;
        }
        .lab-session-card {
            border: 1px solid #cbd5e1;
            border-radius: 12px;
            overflow: hidden;
            margin-bottom: 16px;
            background: white;
        }
        .lab-session-header {
            background: linear-gradient(135deg, #f0f9ff 0%, #e0f2fe 100%);
            padding: 10px 14px;
            border-bottom: 1px solid #bae6fd;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
        }
        .lab-session-time {
            font-size: 13px;
            font-weight: 800;
            color: #0c4a6e;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .lab-session-meta {
            font-size: 11px;
            color: #475569;
            display: flex;
            flex-wrap: wrap;
            gap: 6px 12px;
        }
        .lab-exam-block {
            border-bottom: 1px solid #e2e8f0;
        }
        .lab-exam-block:last-child {
            border-bottom: none;
        }
        .lab-exam-title {
            background: #f8fafc;
            padding: 8px 14px;
            font-size: 12px;
            font-weight: 800;
            color: #1e293b;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            border-bottom: 1px solid #e2e8f0;
        }
        .lab-kat-badge {
            font-size: 10px;
            font-weight: 800;
            padding: 2px 7px;
            border-radius: 999px;
            background: #dbeafe;
            color: #1d4ed8;
        }
        .lab-table-wrap {
            overflow-x: auto;
        }
        .lab-result-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 12px;
        }
        .lab-result-table th {
            background: #ffffff;
            color: #64748b;
            font-weight: 700;
            padding: 7px 12px;
            border-bottom: 1px solid #e2e8f0;
            font-size: 11px;
            text-transform: uppercase;
        }
        .lab-result-table td {
            padding: 8px 12px;
            border-bottom: 1px solid #f1f5f9;
            vertical-align: top;
            color: #1e293b;
        }
        .lab-result-table tbody tr:last-child td {
            border-bottom: none;
        }
        .lab-result-table tbody tr.row-abnormal-high {
            background-color: #fef2f2;
        }
        .lab-result-table tbody tr.row-abnormal-low {
            background-color: #eff6ff;
        }
        .lab-val-cell {
            font-weight: 700;
            white-space: pre-wrap;
        }
        .lab-val-high { color: #dc2626; }
        .lab-val-low { color: #2563eb; }
        .lab-flag-badge {
            display: inline-block;
            padding: 2px 7px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
        }
        .lab-flag-high { background: #fee2e2; color: #b91c1c; }
        .lab-flag-low { background: #dbeafe; color: #1d4ed8; }
        .lab-flag-note { background: #fef3c7; color: #92400e; }
        .lab-loading-box, .lab-empty-box {
            text-align: center;
            padding: 36px 16px;
            color: #64748b;
            background: #f8fafc;
            border: 1px dashed #cbd5e1;
            border-radius: 12px;
            font-size: 13px;
        }
        .lab-spinner {
            width: 30px;
            height: 30px;
            border: 3px solid #e2e8f0;
            border-top-color: #0284c7;
            border-radius: 50%;
            animation: labSpin 0.8s linear infinite;
            margin: 0 auto 10px;
        }
        @keyframes labSpin {
            to { transform: rotate(360deg); }
        }
        .modal-action-footer {
            display: flex;
            justify-content: flex-end;
            margin-top: 18px;
            padding-top: 14px;
            border-top: 1px solid #e2e8f0;
        }
        .btn-cancel {
            background: #f1f5f9;
            color: #475569;
            border: none;
            padding: 9px 18px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 700;
            cursor: pointer;
        }
        .btn-cancel:hover {
            background: #e2e8f0;
        }
        .toggle-btn {
            border: none;
            background: transparent;
            padding: 6px 12px;
            font-size: 13px;
            font-weight: 600;
            border-radius: 6px;
            cursor: pointer;
            color: var(--gray);
        }
        .toggle-btn.active {
            background: white;
            color: var(--primary-dark);
            box-shadow: 0 1px 2px rgba(0,0,0,0.08);
        }

        /* Operation Cards (Mobile) */
        .op-cards {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .op-card {
            background: white;
            border-radius: var(--radius);
            padding: 16px;
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--card-border);
            border-left: 5px solid #94a3b8;
        }

        .op-card.status-selesai {
            border-left-color: #16a34a;
            background: linear-gradient(to right, #f0fdf4 0%, #ffffff 8%);
        }
        .op-card.status-proses {
            border-left-color: #2563eb;
            background: linear-gradient(to right, #eff6ff 0%, #ffffff 8%);
        }
        .op-card.status-menunggu {
            border-left-color: #f59e0b;
            background: linear-gradient(to right, #fffbeb 0%, #ffffff 8%);
        }

        .card-header-row {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            gap: 8px;
            margin-bottom: 8px;
        }

        .patient-name {
            font-size: 16px;
            font-weight: 700;
            color: #0f172a;
        }

        .status-badge {
            font-size: 11px;
            font-weight: 700;
            padding: 4px 8px;
            border-radius: 999px;
            white-space: nowrap;
            text-transform: uppercase;
        }
        .badge-selesai { background: #dcfce7; color: #166534; }
        .badge-proses { background: #dbeafe; color: #1e40af; }
        .badge-menunggu { background: #fef3c7; color: #92400e; }

        .time-badge {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            background: #ede9fe;
            color: #6d28d9;
            font-weight: 700;
            padding: 3px 8px;
            border-radius: 6px;
            font-size: 12px;
        }

        .card-info-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px 14px;
            font-size: 13px;
            margin-top: 8px;
            padding-top: 8px;
            border-top: 1px dashed #e2e8f0;
        }

        .info-item {
            display: flex;
            flex-direction: column;
        }
        .info-label {
            font-size: 11px;
            color: var(--gray);
            margin-bottom: 2px;
        }
        .info-val {
            font-weight: 600;
            color: #334155;
        }

        /* Table View */
        .table-responsive {
            background: white;
            border-radius: var(--radius);
            box-shadow: var(--shadow-sm);
            border: 1px solid var(--card-border);
            overflow-x: auto;
            -webkit-overflow-scrolling: touch;
            display: none;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            text-align: left;
        }

        table th {
            background: #f8fafc;
            color: #475569;
            font-weight: 700;
            padding: 12px 14px;
            border-bottom: 2px solid #e2e8f0;
            white-space: nowrap;
        }

        table td {
            padding: 12px 14px;
            border-bottom: 1px solid #f1f5f9;
            vertical-align: middle;
        }

        table tbody tr:hover {
            background-color: #f8fafc;
        }

        .empty-box {
            background: white;
            border-radius: var(--radius);
            padding: 40px 20px;
            text-align: center;
            color: var(--gray);
            border: 1px dashed #cbd5e1;
        }
        .empty-box svg {
            width: 48px;
            height: 48px;
            stroke: #94a3b8;
            margin-bottom: 12px;
        }

        footer {
            text-align: center;
            padding: 18px;
            font-size: 12px;
            color: var(--gray);
            margin-top: auto;
        }

        @media (max-width: 640px) {
            .stats-grid {
                grid-template-columns: repeat(2, 1fr);
            }
            .card-info-grid {
                grid-template-columns: 1fr;
            }
            .main-container {
                padding: 12px;
            }
        }

        @media (min-width: 860px) {
            .table-responsive.show-desktop {
                display: block;
            }
            .op-cards.hide-desktop {
                display: none;
            }
        }
    </style>
</head>
<body>

<header class="top-navbar">
    <div class="navbar-content">
        <div class="nav-left">
            <a href="index.php" class="btn-back">
                <svg width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" viewBox="0 0 24 24"><path d="M19 12H5M12 19l-7-7 7-7"/></svg>
                <span>Menu Utama</span>
            </a>
            <div class="header-title-box">
                <h1>Jadwal Operasi (OK)</h1>
                <p><?php echo htmlspecialchars($nama_instansi); ?></p>
            </div>
        </div>
        <div>
            <form method="POST" action="logout.php" style="margin:0;">
                <input type="hidden" name="csrf_token" value="<?php echo $_SESSION['csrf_token']; ?>">
                <button type="submit" class="btn-back" style="border:none; cursor:pointer; background: rgba(220, 53, 69, 0.4);" onclick="return confirm('Apakah Anda yakin ingin logout?');">
                    <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg>
                    <span>Logout</span>
                </button>
            </form>
        </div>
    </div>
</header>

<main class="main-container">
    <div class="meta-card">
        <div class="meta-doctor">
            <?php if ($is_dokter_anestesi): ?>
                Dokter Anestesi: <strong><?php echo htmlspecialchars($nama_pegawai); ?></strong>
                <span style="background: #ede9fe; color: #6d28d9; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; margin-left: 6px;">ANESTESI &bull; SEMUA JADWAL OK</span>
            <?php else: ?>
                Dokter Operator: <strong><?php echo htmlspecialchars($nama_pegawai); ?></strong>
                <?php if ($is_super_admin): ?>
                    <span style="background: #fee2e2; color: #dc2626; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; margin-left: 6px;">SUPER ADMIN</span>
                <?php elseif ($kd_dokter): ?>
                    <span style="color: var(--gray); font-size: 12px; margin-left: 6px;">(<?php echo htmlspecialchars($kd_dokter); ?>)</span>
                <?php endif; ?>
            <?php endif; ?>
        </div>
        <form method="GET" class="date-picker-form">
            <input type="date" name="tanggal" value="<?php echo htmlspecialchars($tanggal); ?>" class="date-input">
            <button type="submit" class="btn-filter-date">Tampilkan</button>
        </form>
    </div>

    <!-- Stats -->
    <div class="stats-grid">
        <div class="stat-card stat-total active" onclick="filterByStatus('all')">
            <div class="stat-num"><?php echo $total_ok; ?></div>
            <div class="stat-label">Total Operasi</div>
        </div>
        <div class="stat-card stat-menunggu" onclick="filterByStatus('menunggu')">
            <div class="stat-num"><?php echo $menunggu_ok; ?></div>
            <div class="stat-label">Menunggu</div>
        </div>
        <div class="stat-card stat-proses" onclick="filterByStatus('proses')">
            <div class="stat-num"><?php echo $proses_ok; ?></div>
            <div class="stat-label">Sedang Proses</div>
        </div>
        <div class="stat-card stat-selesai" onclick="filterByStatus('selesai')">
            <div class="stat-num"><?php echo $selesai_ok; ?></div>
            <div class="stat-label">Selesai</div>
        </div>
    </div>

    <?php if ($is_dokter_anestesi): ?>
        <!-- Filter Cepat Khusus Dokter Anestesi -->
        <div class="anestesi-filter-bar">
            <div class="scope-pills">
                <button type="button" class="scope-pill active" id="scopeAll" onclick="filterByScope('all')">
                    🏥 Semua Jadwal OK <span class="pill-num"><?php echo $total_ok; ?></span>
                </button>
                <button type="button" class="scope-pill" id="scopeMine" onclick="filterByScope('mine')">
                    🩺 Terkait Saya <span class="pill-num"><?php echo $total_terkait_saya; ?></span>
                </button>
                <button type="button" class="scope-pill" id="scopeBelumPpa" onclick="filterByScope('belum_ppa')">
                    ⏳ Belum Pre-Anestesi <span class="pill-num"><?php echo $total_belum_ppa; ?></span>
                </button>
            </div>
            <span style="font-size: 11px; color: #64748b;">Menampilkan seluruh jadwal OK beserta status pre-anestesi / konsul anestesi</span>
        </div>
    <?php endif; ?>

    <!-- Toolbar -->
    <div class="toolbar">
        <div class="search-box">
            <input type="text" id="searchInput" class="search-input" placeholder="🔍 Cari pasien, No RM, tindakan, operator, anestesi, ruang OK..." onkeyup="filterOps()">
        </div>
        <?php if ($can_view_all_ok && count($daftar_ruang_ok) > 1): ?>
            <select id="selectRuangOk" class="select-ruang-ok" onchange="filterOps()">
                <option value="all">Semua Ruang OK</option>
                <?php foreach (array_keys($daftar_ruang_ok) as $ruang_nm): ?>
                    <option value="<?php echo htmlspecialchars(strtolower($ruang_nm)); ?>"><?php echo htmlspecialchars($ruang_nm); ?></option>
                <?php endforeach; ?>
            </select>
        <?php endif; ?>
        <div class="view-toggle">
            <button type="button" class="toggle-btn active" id="btnCardView" onclick="setViewMode('card')">📱 Kartu</button>
            <button type="button" class="toggle-btn" id="btnTableView" onclick="setViewMode('table')">📋 Tabel</button>
        </div>
    </div>

    <?php if (count($data_operasi) > 0): ?>
        <!-- Mobile Card View -->
        <div class="op-cards hide-desktop" id="opCards">
            <?php 
            foreach ($data_operasi as $op): 
                $st = strtolower($op['status']);
                if (strpos($st, 'selesai') !== false) {
                    $status_key = 'selesai';
                    $badge_class = 'badge-selesai';
                    $card_class = 'status-selesai';
                } else if (strpos($st, 'proses') !== false) {
                    $status_key = 'proses';
                    $badge_class = 'badge-proses';
                    $card_class = 'status-proses';
                } else {
                    $status_key = 'menunggu';
                    $badge_class = 'badge-menunggu';
                    $card_class = 'status-menunggu';
                }
                $json_op = htmlspecialchars(json_encode([
                    'no_rawat' => $op['no_rawat'],
                    'nm_pasien' => $op['nm_pasien'],
                    'no_rkm_medis' => $op['no_rkm_medis'],
                    'nm_ruang_ok' => $op['nm_ruang_ok'],
                    'nm_perawatan' => $op['nm_perawatan']
                ]), ENT_QUOTES, 'UTF-8');
                $search_str = strtolower($op['nm_pasien'] . ' ' . $op['no_rkm_medis'] . ' ' . $op['no_rawat'] . ' ' . $op['nm_perawatan'] . ' ' . $op['nm_ruang_ok'] . ' ' . $op['nm_dokter'] . ' ' . $op['ane_nama']);
            ?>
                <div class="op-card <?php echo $card_class; ?>"
                     data-status="<?php echo $status_key; ?>"
                     data-ruang="<?php echo htmlspecialchars(strtolower(trim($op['nm_ruang_ok']))); ?>"
                     data-mine="<?php echo $op['terkait_saya']; ?>"
                     data-ppa="<?php echo $op['sudah_ppa']; ?>"
                     data-search="<?php echo htmlspecialchars($search_str, ENT_QUOTES, 'UTF-8'); ?>">
                    <div class="card-header-row">
                        <div>
                            <div class="time-badge">
                                ⏱️ <?php echo substr($op['jam_mulai'], 0, 5); ?> - <?php echo substr($op['jam_selesai'], 0, 5); ?> WIB
                            </div>
                            <div class="patient-name" style="margin-top: 6px;"><?php echo htmlspecialchars($op['nm_pasien']); ?></div>
                        </div>
                        <span class="status-badge <?php echo $badge_class; ?>"><?php echo htmlspecialchars($op['status']); ?></span>
                    </div>

                    <div class="card-info-grid">
                        <div class="info-item" style="grid-column: 1 / -1;">
                            <span class="info-label">Tindakan / Paket Operasi</span>
                            <span class="info-val" style="color: #6d28d9; font-size: 14px;">✂️ <?php echo htmlspecialchars($op['nm_perawatan']); ?></span>
                        </div>
                        <div class="info-item">
                            <span class="info-label">No. Rekam Medis</span>
                            <span class="info-val"><?php echo htmlspecialchars($op['no_rkm_medis']); ?></span>
                        </div>
                        <div class="info-item">
                            <span class="info-label">Ruang Operasi (OK)</span>
                            <span class="info-val">🏥 <?php echo htmlspecialchars($op['nm_ruang_ok']); ?></span>
                        </div>
                        <div class="info-item">
                            <span class="info-label">No. Rawat</span>
                            <span class="info-val"><?php echo htmlspecialchars($op['no_rawat']); ?></span>
                        </div>
                        <div class="info-item">
                            <span class="info-label">Penjamin</span>
                            <span class="info-val"><?php echo htmlspecialchars($op['png_jawab']); ?></span>
                        </div>
                        <?php if ($can_view_all_ok): ?>
                        <div class="info-item" style="grid-column: 1 / -1;">
                            <span class="info-label">Dokter Operator</span>
                            <span class="info-val">👨‍⚕️ <?php echo htmlspecialchars($op['nm_dokter']); ?></span>
                        </div>
                        <?php endif; ?>
                    </div>

                    <div class="card-footer-actions">
                        <div>
                            <span class="ane-badge <?php echo htmlspecialchars($op['ane_sumber']); ?><?php echo $op['terkait_saya'] ? ' mine-tag' : ''; ?>">
                                <?php echo $op['ane_sumber'] === 'belum' ? '⏳' : '🩺'; ?>
                                <?php echo htmlspecialchars($op['ane_label']); ?>
                                <?php if (!empty($op['ane_nama'])): ?>
                                    : <?php echo htmlspecialchars($op['ane_nama']); ?>
                                <?php endif; ?>
                            </span>
                        </div>
                        <button type="button" class="btn-lab-check <?php echo ((int)$op['jml_lab'] > 0) ? '' : 'no-lab'; ?>" onclick='bukaModalLab(<?php echo $json_op; ?>)' title="Cek hasil pemeriksaan laboratorium pasien">
                            🧪 Lab <span class="lab-count-pill"><?php echo (int)$op['jml_lab']; ?></span>
                        </button>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>

        <!-- Desktop Table View -->
        <div class="table-responsive show-desktop" id="opTable">
            <table>
                <thead>
                    <tr>
                        <th>Jam</th>
                        <th>No. Rawat</th>
                        <th>No. RM</th>
                        <th>Nama Pasien</th>
                        <th>Tindakan Operasi</th>
                        <th>Ruang OK</th>
                        <th>Penjamin</th>
                        <?php if ($can_view_all_ok): ?>
                            <th>Dokter Operator</th>
                        <?php endif; ?>
                        <th>Anestesi / Pre-Op</th>
                        <th>Status</th>
                        <th style="text-align:center;">Lab</th>
                    </tr>
                </thead>
                <tbody>
                    <?php 
                    foreach ($data_operasi as $op): 
                        $st = strtolower($op['status']);
                        if (strpos($st, 'selesai') !== false) {
                            $status_key = 'selesai';
                            $badge = '<span class="status-badge badge-selesai">' . htmlspecialchars($op['status']) . '</span>';
                        } else if (strpos($st, 'proses') !== false) {
                            $status_key = 'proses';
                            $badge = '<span class="status-badge badge-proses">' . htmlspecialchars($op['status']) . '</span>';
                        } else {
                            $status_key = 'menunggu';
                            $badge = '<span class="status-badge badge-menunggu">' . htmlspecialchars($op['status']) . '</span>';
                        }
                        $json_op = htmlspecialchars(json_encode([
                            'no_rawat' => $op['no_rawat'],
                            'nm_pasien' => $op['nm_pasien'],
                            'no_rkm_medis' => $op['no_rkm_medis'],
                            'nm_ruang_ok' => $op['nm_ruang_ok'],
                            'nm_perawatan' => $op['nm_perawatan']
                        ]), ENT_QUOTES, 'UTF-8');
                        $search_str = strtolower($op['nm_pasien'] . ' ' . $op['no_rkm_medis'] . ' ' . $op['no_rawat'] . ' ' . $op['nm_perawatan'] . ' ' . $op['nm_ruang_ok'] . ' ' . $op['nm_dokter'] . ' ' . $op['ane_nama']);
                    ?>
                        <tr data-status="<?php echo $status_key; ?>"
                            data-ruang="<?php echo htmlspecialchars(strtolower(trim($op['nm_ruang_ok']))); ?>"
                            data-mine="<?php echo $op['terkait_saya']; ?>"
                            data-ppa="<?php echo $op['sudah_ppa']; ?>"
                            data-search="<?php echo htmlspecialchars($search_str, ENT_QUOTES, 'UTF-8'); ?>">
                            <td><span class="time-badge"><?php echo substr($op['jam_mulai'], 0, 5); ?> - <?php echo substr($op['jam_selesai'], 0, 5); ?></span></td>
                            <td><strong><?php echo htmlspecialchars($op['no_rawat']); ?></strong></td>
                            <td><?php echo htmlspecialchars($op['no_rkm_medis']); ?></td>
                            <td><strong><?php echo htmlspecialchars($op['nm_pasien']); ?></strong></td>
                            <td><span style="color: #6d28d9; font-weight: 700;"><?php echo htmlspecialchars($op['nm_perawatan']); ?></span></td>
                            <td><?php echo htmlspecialchars($op['nm_ruang_ok']); ?></td>
                            <td><?php echo htmlspecialchars($op['png_jawab']); ?></td>
                            <?php if ($can_view_all_ok): ?>
                                <td><?php echo htmlspecialchars($op['nm_dokter']); ?></td>
                            <?php endif; ?>
                            <td>
                                <span class="ane-badge <?php echo htmlspecialchars($op['ane_sumber']); ?><?php echo $op['terkait_saya'] ? ' mine-tag' : ''; ?>">
                                    <?php echo $op['ane_sumber'] === 'belum' ? '⏳' : '🩺'; ?>
                                    <?php echo htmlspecialchars($op['ane_label']); ?>
                                </span>
                                <?php if (!empty($op['ane_nama'])): ?>
                                    <span class="ane-sub-name"><?php echo htmlspecialchars($op['ane_nama']); ?></span>
                                <?php endif; ?>
                            </td>
                            <td><?php echo $badge; ?></td>
                            <td style="text-align:center;">
                                <button type="button" class="btn-lab-check <?php echo ((int)$op['jml_lab'] > 0) ? '' : 'no-lab'; ?>" onclick='bukaModalLab(<?php echo $json_op; ?>)' title="Cek hasil pemeriksaan laboratorium pasien">
                                    🧪 Lab <span class="lab-count-pill"><?php echo (int)$op['jml_lab']; ?></span>
                                </button>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php else: ?>
        <div class="empty-box">
            <svg fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 6v6h4.5m4.5 0a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
            <h3 style="font-size: 16px; margin-bottom: 6px; color: #334155;">Tidak Ada Jadwal Operasi</h3>
            <p style="font-size: 13px;">Tidak ditemukan booking operasi untuk tanggal <?php echo date('d/m/Y', strtotime($tanggal)); ?>.</p>
        </div>
    <?php endif; ?>
</main>

<!-- Modal Hasil Pemeriksaan Laboratorium -->
<div id="modalLab" class="modal">
    <div class="modal-content">
        <button type="button" class="modal-close" onclick="tutupModalLab()">&times;</button>

        <h3 class="lab-modal-title">🧪 Hasil Pemeriksaan Laboratorium (Pre-Op / Aktif)</h3>
        <p style="font-size: 12px; color: var(--gray); margin-bottom: 8px;">
            Riwayat hasil pemeriksaan laboratorium pasien berdasarkan No. Rawat
        </p>

        <div class="patient-summary-box">
            <div>Pasien: <strong id="lab_nama_pasien">-</strong></div>
            <div>No. RM: <strong id="lab_no_rm">-</strong></div>
            <div>No. Rawat: <strong id="lab_no_rawat" style="font-family:monospace;">-</strong></div>
            <div>Ruang OK: <strong id="lab_ruang_ok">-</strong></div>
            <div>Tindakan: <strong id="lab_tindakan">-</strong></div>
        </div>

        <div class="lab-toolbar">
            <div class="lab-search-wrap">
                <svg width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>
                <input type="text" id="labSearchInput" placeholder="Cari parameter lab (misal: Hemoglobin, Trombosit, PT, APTT, GDS)..." oninput="filterHasilLab()">
            </div>
            <button type="button" class="btn-refresh-lab" onclick="muatUlangHasilLab()">
                🔄 Muat Ulang
            </button>
        </div>

        <div id="labSummaryStrip" class="lab-summary-strip" style="display:none;"></div>

        <div id="labContentArea">
            <div class="lab-loading-box">
                <div class="lab-spinner"></div>
                <div>Memuat hasil pemeriksaan laboratorium...</div>
            </div>
        </div>

        <div class="modal-action-footer">
            <button type="button" class="btn-cancel" onclick="tutupModalLab()">Tutup</button>
        </div>
    </div>
</div>

<footer>
    &copy; <?php echo date('Y'); ?> IT <?php echo htmlspecialchars($nama_instansi); ?> &bull; Sistem Kamar Operasi (OK)
</footer>

<script>
    let currentFilterStatus = 'all';
    let currentFilterScope = 'all';
    let currentLabPatient = null;
    let currentLabSessions = [];

    function setViewMode(mode) {
        const cardContainer = document.getElementById('opCards');
        const tableContainer = document.getElementById('opTable');
        const btnCard = document.getElementById('btnCardView');
        const btnTable = document.getElementById('btnTableView');

        if (!cardContainer || !tableContainer) return;

        if (mode === 'card') {
            cardContainer.style.display = 'flex';
            tableContainer.style.display = 'none';
            btnCard.classList.add('active');
            btnTable.classList.remove('active');
        } else {
            cardContainer.style.display = 'none';
            tableContainer.style.display = 'block';
            btnCard.classList.remove('active');
            btnTable.classList.add('active');
        }
    }

    function filterByStatus(status) {
        currentFilterStatus = status;
        document.querySelectorAll('.stat-card').forEach(c => c.classList.remove('active'));
        
        if (status === 'all') document.querySelector('.stat-total').classList.add('active');
        if (status === 'menunggu') document.querySelector('.stat-menunggu').classList.add('active');
        if (status === 'proses') document.querySelector('.stat-proses').classList.add('active');
        if (status === 'selesai') document.querySelector('.stat-selesai').classList.add('active');

        filterOps();
    }

    function filterByScope(scope) {
        currentFilterScope = scope;
        document.querySelectorAll('.scope-pill').forEach(p => p.classList.remove('active'));
        if (scope === 'all' && document.getElementById('scopeAll')) document.getElementById('scopeAll').classList.add('active');
        if (scope === 'mine' && document.getElementById('scopeMine')) document.getElementById('scopeMine').classList.add('active');
        if (scope === 'belum_ppa' && document.getElementById('scopeBelumPpa')) document.getElementById('scopeBelumPpa').classList.add('active');

        filterOps();
    }

    function filterOps() {
        const query = (document.getElementById('searchInput').value || '').toLowerCase().trim();
        const ruangEl = document.getElementById('selectRuangOk');
        const ruangFilter = ruangEl ? ruangEl.value : 'all';
        
        const cards = document.querySelectorAll('#opCards .op-card');
        const rows = document.querySelectorAll('#opTable tbody tr');

        function checkMatch(elem) {
            const elStatus = elem.getAttribute('data-status');
            const elRuang = elem.getAttribute('data-ruang') || '';
            const elMine = elem.getAttribute('data-mine') === '1';
            const elPpa = elem.getAttribute('data-ppa') === '1';
            const searchData = elem.getAttribute('data-search') || '';

            const statusMatch = (currentFilterStatus === 'all') || (elStatus === currentFilterStatus);
            const ruangMatch = (ruangFilter === 'all') || (elRuang === ruangFilter);
            const scopeMatch = (currentFilterScope === 'all')
                || (currentFilterScope === 'mine' && elMine)
                || (currentFilterScope === 'belum_ppa' && !elPpa);
            const textMatch = !query || searchData.includes(query);

            return statusMatch && ruangMatch && scopeMatch && textMatch;
        }

        cards.forEach(card => {
            card.style.display = checkMatch(card) ? 'block' : 'none';
        });

        rows.forEach(row => {
            row.style.display = checkMatch(row) ? '' : 'none';
        });
    }

    // Modal Lab Logic
    const modalLab = document.getElementById('modalLab');

    function escapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function formatTanggalOnlyIndo(dateStr) {
        if (!dateStr) return '-';
        const d = dateStr.split('-');
        if (d.length === 3) {
            return `${d[2]}/${d[1]}/${d[0]}`;
        }
        return dateStr;
    }

    function bukaModalLab(op) {
        currentLabPatient = op;
        currentLabSessions = [];

        document.getElementById('lab_nama_pasien').textContent = op.nm_pasien || '-';
        document.getElementById('lab_no_rm').textContent = op.no_rkm_medis || '-';
        document.getElementById('lab_no_rawat').textContent = op.no_rawat || '-';
        document.getElementById('lab_ruang_ok').textContent = op.nm_ruang_ok || '-';
        document.getElementById('lab_tindakan').textContent = op.nm_perawatan || '-';
        document.getElementById('labSearchInput').value = '';

        modalLab.style.display = 'block';
        document.body.style.overflow = 'hidden';

        loadHasilLab(op.no_rawat);
    }

    function tutupModalLab() {
        modalLab.style.display = 'none';
        document.body.style.overflow = 'auto';
    }

    function muatUlangHasilLab() {
        if (currentLabPatient && currentLabPatient.no_rawat) {
            loadHasilLab(currentLabPatient.no_rawat);
        }
    }

    function loadHasilLab(noRawat) {
        const contentArea = document.getElementById('labContentArea');
        const summaryStrip = document.getElementById('labSummaryStrip');
        summaryStrip.style.display = 'none';
        summaryStrip.innerHTML = '';

        contentArea.innerHTML = `
            <div class="lab-loading-box">
                <div class="lab-spinner"></div>
                <div>Memuat hasil pemeriksaan laboratorium...</div>
            </div>
        `;

        fetch('get_hasil_lab.php?no_rawat=' + encodeURIComponent(noRawat), {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store'
        })
            .then(function(response) {
                if (!response.ok) throw new Error('HTTP ' + response.status);
                return response.json();
            })
            .then(function(res) {
                if (!res || res.status !== 'success') {
                    contentArea.innerHTML = `
                        <div class="lab-empty-box" style="color:#b91c1c; border-color:#fecaca; background:#fef2f2;">
                            ⚠️ ${escapeHtml((res && res.message) ? res.message : 'Gagal memuat data laboratorium.')}
                        </div>
                    `;
                    return;
                }

                currentLabSessions = Array.isArray(res.data) ? res.data : [];

                if (!res.found || currentLabSessions.length === 0) {
                    contentArea.innerHTML = `
                        <div class="lab-empty-box">
                            <div style="font-size:28px; margin-bottom:6px;">🧪</div>
                            <strong style="color:#334155;">Belum Ada Hasil Pemeriksaan Laboratorium</strong>
                            <p style="margin-top:4px; font-size:12px;">Tidak ditemukan catatan pemeriksaan lab untuk No. Rawat <code>${escapeHtml(noRawat)}</code>.</p>
                        </div>
                    `;
                    return;
                }

                summaryStrip.style.display = 'flex';
                summaryStrip.innerHTML = `
                    <span class="lab-summary-chip">📅 ${res.total_sesi} Waktu Pemeriksaan</span>
                    <span class="lab-summary-chip">📋 ${res.total_pemeriksaan} Jenis Pemeriksaan Lab</span>
                `;

                renderHasilLab(currentLabSessions, '');
            })
            .catch(function(err) {
                contentArea.innerHTML = `
                    <div class="lab-empty-box" style="color:#b91c1c; border-color:#fecaca; background:#fef2f2;">
                        ⚠️ Terjadi kesalahan jaringan saat mengambil hasil laboratorium (${escapeHtml(err.message)}).
                    </div>
                `;
            });
    }

    function klasifikasiKeteranganLab(ketRaw) {
        const ket = (ketRaw || '').trim();
        if (!ket) return { rowClass: '', valClass: '', badgeHtml: '<span style="color:#94a3b8;">-</span>' };

        const upper = ket.toUpperCase();
        if (upper === 'H' || upper === 'HH' || upper === 'T' || upper === 'TINGGI' || upper === 'HIGH' || upper.includes('KRITIS') || upper === '*') {
            return {
                rowClass: 'row-abnormal-high',
                valClass: 'lab-val-high',
                badgeHtml: `<span class="lab-flag-badge lab-flag-high">${escapeHtml(ket)}</span>`
            };
        }
        if (upper === 'L' || upper === 'LL' || upper === 'R' || upper === 'RENDAH' || upper === 'LOW') {
            return {
                rowClass: 'row-abnormal-low',
                valClass: 'lab-val-low',
                badgeHtml: `<span class="lab-flag-badge lab-flag-low">${escapeHtml(ket)}</span>`
            };
        }
        return {
            rowClass: '',
            valClass: '',
            badgeHtml: `<span class="lab-flag-badge lab-flag-note">${escapeHtml(ket)}</span>`
        };
    }

    function filterHasilLab() {
        const keyword = (document.getElementById('labSearchInput').value || '').toLowerCase().trim();
        renderHasilLab(currentLabSessions, keyword);
    }

    function renderHasilLab(sessions, keyword) {
        const contentArea = document.getElementById('labContentArea');
        if (!sessions || sessions.length === 0) return;

        let html = '';
        let totalMatchedSessions = 0;

        sessions.forEach(function(session) {
            const matchedExams = [];

            (session.pemeriksaan || []).forEach(function(exam) {
                const examTitleMatch = !keyword || (exam.nm_perawatan || '').toLowerCase().includes(keyword);
                const items = exam.items || [];

                if (!keyword || examTitleMatch) {
                    matchedExams.push(exam);
                } else {
                    const filteredItems = items.filter(function(item) {
                        const hay = ((item.pemeriksaan || '') + ' ' + (item.nilai || '') + ' ' + (item.keterangan || '')).toLowerCase();
                        return hay.includes(keyword);
                    });
                    if (filteredItems.length > 0) {
                        matchedExams.push({
                            kd_jenis_prw: exam.kd_jenis_prw,
                            nm_perawatan: exam.nm_perawatan,
                            kategori: exam.kategori,
                            items: filteredItems
                        });
                    }
                }
            });

            if (matchedExams.length === 0) return;
            totalMatchedSessions++;

            const jamShort = session.jam ? String(session.jam).substring(0, 5) : '-';

            html += `<div class="lab-session-card">`;
            html += `
                <div class="lab-session-header">
                    <div class="lab-session-time">
                        <span>📅 ${escapeHtml(formatTanggalOnlyIndo(session.tgl_periksa))}</span>
                        <span>&bull;</span>
                        <span>🕒 ${escapeHtml(jamShort)} WIB</span>
                    </div>
                    <div class="lab-session-meta">
                        <span><strong>PJ Lab:</strong> ${escapeHtml(session.dokter_pj || '-')}</span>
                        <span><strong>Perujuk:</strong> ${escapeHtml(session.dokter_perujuk || '-')}</span>
                        <span><strong>Petugas:</strong> ${escapeHtml(session.petugas_lab || '-')}</span>
                    </div>
                </div>
            `;

            matchedExams.forEach(function(exam) {
                html += `<div class="lab-exam-block">`;
                html += `
                    <div class="lab-exam-title">
                        <span>🔬 ${escapeHtml(exam.nm_perawatan || exam.kd_jenis_prw)}</span>
                        ${exam.kategori ? `<span class="lab-kat-badge">${escapeHtml(exam.kategori)}</span>` : ''}
                    </div>
                `;

                if (!exam.items || exam.items.length === 0) {
                    html += `<div style="padding:10px 14px; font-size:12px; color:#64748b; font-style:italic;">Detail hasil belum diinput pada template pemeriksaan.</div>`;
                } else {
                    html += `
                        <div class="lab-table-wrap">
                            <table class="lab-result-table">
                                <thead>
                                    <tr>
                                        <th style="width:32%;">Pemeriksaan</th>
                                        <th style="width:18%;">Hasil</th>
                                        <th style="width:12%;">Satuan</th>
                                        <th style="width:22%;">Nilai Rujukan</th>
                                        <th style="width:16%;">Keterangan</th>
                                    </tr>
                                </thead>
                                <tbody>
                    `;

                    exam.items.forEach(function(item) {
                        const flag = klasifikasiKeteranganLab(item.keterangan);
                        html += `
                            <tr class="${flag.rowClass}">
                                <td>${escapeHtml(item.pemeriksaan || '-')}</td>
                                <td class="lab-val-cell ${flag.valClass}">${escapeHtml(item.nilai !== '' ? item.nilai : '-')}</td>
                                <td>${escapeHtml(item.satuan !== '' ? item.satuan : '-')}</td>
                                <td>${escapeHtml(item.nilai_rujukan !== '' ? item.nilai_rujukan : '-')}</td>
                                <td>${flag.badgeHtml}</td>
                            </tr>
                        `;
                    });

                    html += `
                                </tbody>
                            </table>
                        </div>
                    `;
                }
                html += `</div>`;
            });

            html += `</div>`;
        });

        if (totalMatchedSessions === 0) {
            contentArea.innerHTML = `
                <div class="lab-empty-box">
                    Tidak ditemukan parameter laboratorium yang cocok dengan kata kunci "<strong>${escapeHtml(keyword)}</strong>".
                </div>
            `;
        } else {
            contentArea.innerHTML = html;
        }
    }

    window.onclick = function(event) {
        if (event.target === modalLab) {
            tutupModalLab();
        }
    };

    document.addEventListener('keydown', function(event) {
        if (event.key === 'Escape' && modalLab.style.display === 'block') {
            tutupModalLab();
        }
    });
</script>

</body>
</html>
