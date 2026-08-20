"""摄像头人脸采集接口（预留）。

用途：
    - 注册：capture() 采集 N 张照片保存到 数据/faces/<name>/，供稳定比特 + 模糊提取器 Gen
    - 认证：capture_frame() 采集单帧 RGB，供 FaceEmbedder 提取 embedding 后 Rep 恢复 bio_key

无摄像头时：可回退用 LFW 数据集目录 / 已有照片，不影响其余链路跑通。
"""

import time
from pathlib import Path
from typing import List

import numpy as np


class FaceCamera:
    """笔记本摄像头人脸采集。"""

    def __init__(self, save_dir: str, camera_index: int = 0,
                 width: int = 640, height: int = 480):
        self.save_dir = Path(save_dir)
        self.camera_index = camera_index
        self.width = width
        self.height = height
        self.save_dir.mkdir(parents=True, exist_ok=True)

    def _open(self):
        try:
            import cv2
        except ImportError:
            raise RuntimeError("opencv-python 未安装，无法使用摄像头")
        cap = cv2.VideoCapture(self.camera_index)
        if not cap.isOpened():
            raise RuntimeError(f"无法打开摄像头 index={self.camera_index}")
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, self.width)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, self.height)
        return cv2, cap

    def capture(self, person_name: str, n_images: int = 1,
                interval: float = 0.4) -> List[Path]:
        """采集 n 张人脸照片，保存到 save_dir/<person_name>/，返回路径列表。"""
        person_dir = self.save_dir / person_name
        person_dir.mkdir(parents=True, exist_ok=True)
        cv2, cap = self._open()
        paths: List[Path] = []
        try:
            print(f"[camera] 为「{person_name}」采集 {n_images} 张（按 q 提前结束）")
            count = 0
            last = 0.0
            while count < n_images:
                ok, frame = cap.read()
                if not ok:
                    continue
                cv2.imshow("face-capture (q=quit)", frame)
                now = time.time()
                if now - last >= interval:
                    ts = time.strftime("%Y%m%d_%H%M%S")
                    p = person_dir / f"{ts}_{count:02d}.jpg"
                    cv2.imwrite(str(p), frame)
                    paths.append(p)
                    print(f"[camera] 已保存 {p}")
                    count += 1
                    last = now
                if cv2.waitKey(1) & 0xFF == ord('q'):
                    break
        finally:
            cap.release()
            cv2.destroyAllWindows()
        return paths

    def capture_frame(self) -> np.ndarray:
        """采集单帧（RGB ndarray），用于实时特征提取。"""
        cv2, cap = self._open()
        try:
            ok, frame = cap.read()
            if not ok:
                raise RuntimeError("读取摄像头帧失败")
            return cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
        finally:
            cap.release()
            cv2.destroyAllWindows()
