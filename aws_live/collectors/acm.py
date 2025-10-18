"""
ACM Collector - Collects certificate data
"""
import boto3
import logging
from typing import Dict, Any, List
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

class ACMCollector:
    def __init__(self, session: boto3.Session):
        self.session = session
        self.acm = session.client('acm')
    
    def collect_all(self) -> Dict[str, Any]:
        """Collect all ACM data"""
        try:
            return {
                'acm': {
                    'certificates': self._collect_certificates()
                }
            }
        except Exception as e:
            logger.error(f"Failed to collect ACM data: {e}")
            return {'acm': {'error': str(e)}}
    
    def _collect_certificates(self) -> List[Dict[str, Any]]:
        """Collect certificates"""
        try:
            response = self.acm.list_certificates()
            certificates = []
            
            for cert in response.get('CertificateSummaryList', []):
                try:
                    # Get detailed certificate info
                    detail = self.acm.describe_certificate(CertificateArn=cert['CertificateArn'])
                    cert_detail = detail.get('Certificate', {})
                    
                    certificates.append({
                        'CertificateArn': cert['CertificateArn'],
                        'DomainName': cert['DomainName'],
                        'Status': cert['Status'],
                        'Type': cert['Type'],
                        'KeyAlgorithm': cert_detail.get('KeyAlgorithm', ''),
                        'SignatureAlgorithm': cert_detail.get('SignatureAlgorithm', ''),
                        'NotBefore': cert_detail.get('NotBefore', ''),
                        'NotAfter': cert_detail.get('NotAfter', ''),
                        'SubjectAlternativeNames': cert_detail.get('SubjectAlternativeNames', []),
                        'InUse': cert_detail.get('InUse', False),
                        'IssuedAt': cert_detail.get('IssuedAt', ''),
                        'CreatedAt': cert_detail.get('CreatedAt', ''),
                        'RenewalEligibility': cert_detail.get('RenewalEligibility', '')
                    })
                except Exception as e:
                    logger.warning(f"Failed to get certificate details for {cert['CertificateArn']}: {e}")
                    continue
            
            return certificates
        except Exception as e:
            logger.error(f"Failed to collect certificates: {e}")
            return []


