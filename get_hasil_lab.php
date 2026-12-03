<?php
require_once 'auth.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

$no_rawat = isset($_GET['no_rawat']) ? trim($_GET['no_rawat']) : '';

if (empty($no_rawat) || strlen($no_rawat) > 25) {
    echo json_encode([
        'status' => 'error',
        'message' => 'No. Rawat tidak valid.'
    ]);
    exit();
}

// Ambil hasil pemeriksaan laboratorium dari periksa_lab, detail_periksa_lab, jns_perawatan_lab, dan template_laboratorium
$query = "SELECT
            pl.no_rawat,
            pl.kd_jenis_prw,
            pl.tgl_periksa,
            pl.jam,
            pl.kategori,
            pl.status AS status_periksa,
            jpl.nm_perawatan,
            COALESCE(dok_pj.nm_dokter, pl.kd_dokter, '-') AS dokter_pj,
            COALESCE(dok_perujuk.nm_dokter, pl.dokter_perujuk, '-') AS dokter_perujuk,
            COALESCE(peg.nama, pl.nip, '-') AS petugas_lab,
            dpl.id_template,
            tl.Pemeriksaan AS nama_pemeriksaan,
            dpl.nilai,
            tl.satuan,
            dpl.nilai_rujukan,
            dpl.keterangan,
            tl.urut
          FROM periksa_lab pl
          INNER JOIN jns_perawatan_lab jpl ON pl.kd_jenis_prw = jpl.kd_jenis_prw
          LEFT JOIN detail_periksa_lab dpl
                 ON pl.no_rawat = dpl.no_rawat
                AND pl.kd_jenis_prw = dpl.kd_jenis_prw
                AND pl.tgl_periksa = dpl.tgl_periksa
                AND pl.jam = dpl.jam
          LEFT JOIN template_laboratorium tl ON dpl.id_template = tl.id_template
          LEFT JOIN dokter dok_pj ON pl.kd_dokter = dok_pj.kd_dokter
          LEFT JOIN dokter dok_perujuk ON pl.dokter_perujuk = dok_perujuk.kd_dokter
          LEFT JOIN pegawai peg ON pl.nip = peg.nik
          WHERE pl.no_rawat = ?
          ORDER BY pl.tgl_periksa DESC, pl.jam DESC, jpl.nm_perawatan ASC, tl.urut ASC, dpl.id_template ASC";

$stmt = mysqli_prepare($koneksi, $query);

if (!$stmt) {
    echo json_encode([
        'status' => 'error',
        'message' => 'Gagal menyiapkan query laboratorium: ' . mysqli_error($koneksi)
    ]);
    exit();
}

mysqli_stmt_bind_param($stmt, "s", $no_rawat);
mysqli_stmt_execute($stmt);
$result = mysqli_stmt_get_result($stmt);

$sessions_map = [];
$total_pemeriksaan = 0;

while ($row = mysqli_fetch_assoc($result)) {
    $session_key = $row['tgl_periksa'] . ' ' . $row['jam'];
    $exam_key = $row['kd_jenis_prw'];

    if (!isset($sessions_map[$session_key])) {
        $sessions_map[$session_key] = [
            'tgl_periksa' => $row['tgl_periksa'],
            'jam' => $row['jam'],
            'status_periksa' => $row['status_periksa'] ?? '',
            'dokter_pj' => $row['dokter_pj'] ?? '-',
            'dokter_perujuk' => $row['dokter_perujuk'] ?? '-',
            'petugas_lab' => $row['petugas_lab'] ?? '-',
            'pemeriksaan_map' => []
        ];
    }

    if (!isset($sessions_map[$session_key]['pemeriksaan_map'][$exam_key])) {
        $total_pemeriksaan++;
        $sessions_map[$session_key]['pemeriksaan_map'][$exam_key] = [
            'kd_jenis_prw' => $row['kd_jenis_prw'],
            'nm_perawatan' => $row['nm_perawatan'],
            'kategori' => $row['kategori'] ?? '',
            'items' => []
        ];
    }

    if ($row['id_template'] !== null) {
        $sessions_map[$session_key]['pemeriksaan_map'][$exam_key]['items'][] = [
            'id_template' => (int)$row['id_template'],
            'pemeriksaan' => $row['nama_pemeriksaan'] ?? '-',
            'nilai' => $row['nilai'] ?? '',
            'satuan' => $row['satuan'] ?? '',
            'nilai_rujukan' => $row['nilai_rujukan'] ?? '',
            'keterangan' => $row['keterangan'] ?? ''
        ];
    }
}

mysqli_stmt_close($stmt);

// Ubah map associative menjadi list terurut untuk JSON
$sessions = [];
foreach ($sessions_map as $session) {
    $session['pemeriksaan'] = array_values($session['pemeriksaan_map']);
    unset($session['pemeriksaan_map']);
    $sessions[] = $session;
}

echo json_encode([
    'status' => 'success',
    'found' => count($sessions) > 0,
    'no_rawat' => $no_rawat,
    'total_sesi' => count($sessions),
    'total_pemeriksaan' => $total_pemeriksaan,
    'data' => $sessions
]);
exit();
