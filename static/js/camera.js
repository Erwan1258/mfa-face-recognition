// Gestion de la caméra pour la reconnaissance faciale

class CameraManager {
    constructor(videoElement, canvasElement) {
        this.video = videoElement;
        this.canvas = canvasElement;
        this.stream = null;
        this.isRunning = false;
    }

    async start() {
        try {
            this.stream = await navigator.mediaDevices.getUserMedia({
                video: {
                    facingMode: 'user',
                    width: { ideal: 640 },
                    height: { ideal: 480 }
                },
                audio: false
            });

            this.video.srcObject = this.stream;
            await this.video.play();
            this.isRunning = true;
            return true;
        } catch (error) {
            console.error('Erreur d\'accès à la caméra:', error);
            throw new Error('Impossible d\'accéder à la caméra. Vérifiez vos permissions.');
        }
    }

    stop() {
        if (this.stream) {
            this.stream.getTracks().forEach(track => track.stop());
            this.stream = null;
        }
        this.isRunning = false;
    }

    capture() {
        if (!this.isRunning) {
            throw new Error('La caméra n\'est pas active');
        }

        const context = this.canvas.getContext('2d');
        const width = this.video.videoWidth || 640;
        const height = this.video.videoHeight || 480;

        this.canvas.width = width;
        this.canvas.height = height;
        context.drawImage(this.video, 0, 0, width, height);

        return this.canvas.toDataURL('image/jpeg', 0.9);
    }

    capturePhoto() {
        if (!this.isRunning) {
            throw new Error('La caméra n\'est pas active');
        }

        const context = this.canvas.getContext('2d');
        const width = this.video.videoWidth || 640;
        const height = this.video.videoHeight || 480;

        this.canvas.width = width;
        this.canvas.height = height;
        context.drawImage(this.video, 0, 0, width, height);

        return this.canvas.toDataURL('image/jpeg', 0.95);
    }
}

// Exporter pour une utilisation globale
window.CameraManager = CameraManager;